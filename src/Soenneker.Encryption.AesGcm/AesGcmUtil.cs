using System;
using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Soenneker.Extensions.String;

namespace Soenneker.Encryption.AesGcm;

/// <summary>
/// A .NET utility wrapping AES-GCM BCL for symmetric encryption.
/// </summary>
public static class AesGcmUtil
{
    private const int _stackLimit = 512;

    /// <summary>
    /// Encrypts a UTF-8 string and returns an encoded payload in the format prefix:nonce:ciphertext:tag.
    /// </summary>
    /// <param name="plaintext">UTF-8 text to encrypt.</param>
    /// <param name="keyMaterial">Base64-encoded AES key or other string material normalized by <see cref="BuildKey(string)"/>.</param>
    /// <param name="associatedData">Additional authenticated data bound to the ciphertext.</param>
    /// <param name="prefix">Version prefix stored at the start of the encoded payload.</param>
    /// <returns>The versioned, Base64-encoded payload.</returns>
    public static string Encrypt(string plaintext, string keyMaterial, string? associatedData = null,
        string prefix = AesGcmConstants.DefaultPrefix)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        ValidatePrefix(prefix);

        ValidateKeyMaterial(keyMaterial);

        int byteCount = Encoding.UTF8.GetByteCount(plaintext);
        int length = checked(prefix.Length + 3 + Base64.GetMaxEncodedToUtf8Length(AesGcmConstants.NonceSizeInBytes) +
            Base64.GetMaxEncodedToUtf8Length(byteCount) + Base64.GetMaxEncodedToUtf8Length(AesGcmConstants.TagSizeInBytes));
        return string.Create(length, (plaintext, keyMaterial, associatedData, prefix, byteCount), static (destination, state) =>
        {
            Span<byte> nonce = stackalloc byte[AesGcmConstants.NonceSizeInBytes];
            Span<byte> tag = stackalloc byte[AesGcmConstants.TagSizeInBytes];
            RandomNumberGenerator.Fill(nonce);
            int size = checked(state.byteCount + Encoding.UTF8.GetByteCount(state.associatedData.AsSpan()));
            byte[]? rented = null;
            Span<byte> buffer = size <= _stackLimit ? stackalloc byte[size] : (rented = ArrayPool<byte>.Shared.Rent(size)).AsSpan(0, size);
            try
            {
                Span<byte> data = buffer[..state.byteCount];
                Span<byte> aad = buffer[state.byteCount..];
                Encoding.UTF8.GetBytes(state.plaintext, data);
                Encoding.UTF8.GetBytes(state.associatedData.AsSpan(), aad);
                using var aes = CreateCipher(state.keyMaterial);
                aes.Encrypt(nonce, data, data, tag, aad);

                state.prefix.AsSpan().CopyTo(destination);
                destination = destination[state.prefix.Length..];
                WriteField(ref destination, nonce);
                WriteField(ref destination, data);
                WriteField(ref destination, tag);
            }
            finally
            {
                Clear(buffer, rented);
            }
        });
    }

    /// <summary>
    /// Decrypts an encoded AES-GCM payload produced by <see cref="Encrypt(string,string,string?,string)"/>.
    /// </summary>
    /// <param name="encryptedValue">Versioned payload returned by <see cref="Encrypt(string,string,string?,string)"/>.</param>
    /// <param name="keyMaterial">The same key material used for encryption.</param>
    /// <param name="associatedData">Additional authenticated data bound to the ciphertext.</param>
    /// <param name="expectedPrefix">Required payload version prefix.</param>
    /// <returns>The authenticated UTF-8 plaintext.</returns>
    public static string Decrypt(string encryptedValue, string keyMaterial, string? associatedData = null,
        string expectedPrefix = AesGcmConstants.DefaultPrefix)
    {
        ValidateKeyMaterial(keyMaterial);

        if (encryptedValue.IsNullOrWhiteSpace())
            throw new ArgumentException("AES-GCM encrypted value is required.", nameof(encryptedValue));

        ValidatePrefix(expectedPrefix);
        return DecryptCore(encryptedValue, keyMaterial, associatedData, expectedPrefix, throwOnFormatError: true)!;
    }

    private static string? DecryptCore(ReadOnlySpan<char> value, string keyMaterial, string? associatedData, string expectedPrefix,
        bool throwOnFormatError)
    {
        Span<Range> parts = stackalloc Range[5];
        if (value.Split(parts, ':') != 4 || !value[parts[0]].SequenceEqual(expectedPrefix))
        {
            if (throwOnFormatError)
                throw new FormatException("AES-GCM payload is not in a supported encrypted format.");

            return null;
        }

        Span<byte> nonce = stackalloc byte[AesGcmConstants.NonceSizeInBytes];
        Span<byte> tag = stackalloc byte[AesGcmConstants.TagSizeInBytes];
        ReadOnlySpan<char> ciphertext = value[parts[2]];
        int capacity = Base64.GetMaxDecodedFromUtf8Length(ciphertext.Length);
        int size = checked(capacity + Encoding.UTF8.GetByteCount(associatedData.AsSpan()));
        byte[]? rented = null;
        Span<byte> buffer = size <= _stackLimit ? stackalloc byte[size] : (rented = ArrayPool<byte>.Shared.Rent(size)).AsSpan(0, size);
        try
        {
            int nonceLength = DecodeField(value[parts[1]], nonce, throwOnFormatError);
            int dataLength = DecodeField(ciphertext, buffer[..capacity], throwOnFormatError);
            int tagLength = DecodeField(value[parts[3]], tag, throwOnFormatError);
            if (throwOnFormatError)
                AesGcmEncryptedPayload.ValidateLengths(nonceLength, tagLength);
            else if (nonceLength != nonce.Length || tagLength != tag.Length || dataLength < 0)
                return null;

            Span<byte> data = buffer[..dataLength];
            Span<byte> aad = buffer[capacity..];
            Encoding.UTF8.GetBytes(associatedData.AsSpan(), aad);
            using var aes = CreateCipher(keyMaterial);
            aes.Decrypt(nonce, data, tag, data, aad);
            return Encoding.UTF8.GetString(data);
        }
        finally
        {
            Clear(buffer, rented);
        }
    }

    /// <summary>
    /// Attempts to decrypt an encoded AES-GCM payload without throwing for malformed payloads or authentication failures.
    /// </summary>
    /// <param name="encryptedValue">Versioned encrypted payload.</param>
    /// <param name="keyMaterial">The key material expected to authenticate the payload.</param>
    /// <param name="plaintext">Receives the plaintext on success; otherwise, <see langword="null"/>.</param>
    /// <param name="associatedData">Additional authenticated data bound to the ciphertext.</param>
    /// <param name="expectedPrefix">Required payload version prefix.</param>
    /// <returns><see langword="true"/> when the payload was parsed and authenticated; otherwise, <see langword="false"/>.</returns>
    public static bool TryDecrypt(string encryptedValue, string keyMaterial, out string? plaintext,
        string? associatedData = null, string expectedPrefix = AesGcmConstants.DefaultPrefix)
    {
        try
        {
            if (keyMaterial.IsNullOrWhiteSpace() || !IsValidPrefix(expectedPrefix))
            {
                plaintext = null;
                return false;
            }

            plaintext = DecryptCore(encryptedValue, keyMaterial, associatedData, expectedPrefix, throwOnFormatError: false);
            return plaintext is not null;
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException or FormatException
                                       or InvalidOperationException)
        {
            plaintext = null;
            return false;
        }
    }

    /// <summary>
    /// Encrypts bytes and returns the raw nonce, ciphertext, and authentication tag.
    /// </summary>
    /// <param name="plaintext">Unencrypted bytes to protect.</param>
    /// <param name="keyMaterial">Key bytes used by the cryptographic operation.</param>
    /// <returns>The resulting aes Gcm Encrypted Payload.</returns>
    public static AesGcmEncryptedPayload Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> keyMaterial)
    {
        return Encrypt(plaintext, keyMaterial, ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Encrypts bytes with associated authenticated data and returns the raw nonce, ciphertext, and authentication tag.
    /// </summary>
    /// <param name="plaintext">Unencrypted bytes to protect.</param>
    /// <param name="keyMaterial">Key bytes used by the cryptographic operation.</param>
    /// <param name="associatedData">Additional authenticated data bound to the ciphertext.</param>
    /// <returns>The resulting aes Gcm Encrypted Payload.</returns>
    public static AesGcmEncryptedPayload Encrypt(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> keyMaterial,
        ReadOnlySpan<byte> associatedData)
    {
        Span<byte> key = stackalloc byte[32];
        try
        {
            int length = WriteKey(keyMaterial, key);
            return EncryptWithKey(plaintext, key[..length], associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Decrypts a raw AES-GCM payload.
    /// </summary>
    /// <param name="payload">Payload processed by the operation.</param>
    /// <param name="keyMaterial">AES key bytes or other non-empty material normalized by <see cref="BuildKey(ReadOnlySpan{byte})"/>.</param>
    /// <returns>The authenticated plaintext bytes.</returns>
    public static byte[] Decrypt(AesGcmEncryptedPayload payload, ReadOnlySpan<byte> keyMaterial)
    {
        return Decrypt(payload, keyMaterial, ReadOnlySpan<byte>.Empty);
    }

    /// <summary>
    /// Decrypts a raw AES-GCM payload with associated authenticated data.
    /// </summary>
    /// <param name="payload">Payload processed by the operation.</param>
    /// <param name="keyMaterial">Key bytes used by the cryptographic operation.</param>
    /// <param name="associatedData">Additional authenticated data bound to the ciphertext.</param>
    /// <returns>The resulting byte[].</returns>
    public static byte[] Decrypt(AesGcmEncryptedPayload payload, ReadOnlySpan<byte> keyMaterial,
        ReadOnlySpan<byte> associatedData)
    {
        ArgumentNullException.ThrowIfNull(payload);
        payload.Validate();

        Span<byte> key = stackalloc byte[32];
        try
        {
            int length = WriteKey(keyMaterial, key);
            return DecryptWithKey(payload, key[..length], associatedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Builds a usable AES key from configured key material.
    /// </summary>
    /// <param name="keyMaterial">Base64-encoded AES key or other string material hashed with SHA-256.</param>
    /// <returns>A newly allocated 16-, 24-, or 32-byte AES key.</returns>
    public static byte[] BuildKey(string keyMaterial)
    {
        ValidateKeyMaterial(keyMaterial);

        Span<byte> key = stackalloc byte[32];
        try
        {
            int length = WriteKey(keyMaterial, key);
            return key[..length].ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Builds a usable AES key from configured key material bytes.
    /// </summary>
    /// <param name="keyMaterial">Key bytes used by the cryptographic operation.</param>
    /// <returns>The resulting byte[].</returns>
    public static byte[] BuildKey(ReadOnlySpan<byte> keyMaterial)
    {
        Span<byte> key = stackalloc byte[32];
        try
        {
            int length = WriteKey(keyMaterial, key);
            return key[..length].ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static int WriteKey(ReadOnlySpan<byte> keyMaterial, Span<byte> key)
    {
        if (keyMaterial.IsEmpty)
            throw new ArgumentException("AES key material is required.", nameof(keyMaterial));

        if (!IsValidAesKeyLength(keyMaterial.Length))
            return SHA256.HashData(keyMaterial, key);

        keyMaterial.CopyTo(key);
        return keyMaterial.Length;
    }

    private static System.Security.Cryptography.AesGcm CreateCipher(string keyMaterial)
    {
        Span<byte> key = stackalloc byte[32];
        try
        {
            int length = WriteKey(keyMaterial, key);
            return new System.Security.Cryptography.AesGcm(key[..length], AesGcmConstants.TagSizeInBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static int WriteKey(string keyMaterial, Span<byte> key)
    {
        if (Convert.TryFromBase64String(keyMaterial, key, out int written) && IsValidAesKeyLength(written))
            return written;

        int size = Encoding.UTF8.GetByteCount(keyMaterial);
        byte[]? rented = null;
        Span<byte> bytes = size <= _stackLimit ? stackalloc byte[size] : (rented = ArrayPool<byte>.Shared.Rent(size)).AsSpan(0, size);
        try
        {
            Encoding.UTF8.GetBytes(keyMaterial, bytes);
            return SHA256.HashData(bytes, key);
        }
        finally
        {
            Clear(bytes, rented);
        }
    }

    private static AesGcmEncryptedPayload EncryptWithKey(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(AesGcmConstants.NonceSizeInBytes);
        byte[] ciphertext = new byte[plaintext.Length];
        byte[] tag = new byte[AesGcmConstants.TagSizeInBytes];

        using var aes = new System.Security.Cryptography.AesGcm(key, AesGcmConstants.TagSizeInBytes);
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        return new AesGcmEncryptedPayload(nonce, ciphertext, tag);
    }

    private static byte[] DecryptWithKey(AesGcmEncryptedPayload payload, ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> associatedData)
    {
        byte[] plaintext = new byte[payload.Ciphertext.Length];

        try
        {
            using var aes = new System.Security.Cryptography.AesGcm(key, AesGcmConstants.TagSizeInBytes);
            aes.Decrypt(payload.Nonce, payload.Ciphertext, payload.Tag, plaintext, associatedData);

            return plaintext;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw;
        }
    }

    private static void Clear(Span<byte> bytes, byte[]? rented)
    {
        CryptographicOperations.ZeroMemory(bytes);
        if (rented is not null)
            ArrayPool<byte>.Shared.Return(rented);
    }

    private static void WriteField(ref Span<char> remaining, scoped ReadOnlySpan<byte> value)
    {
        remaining[0] = ':';
        if (!Convert.TryToBase64Chars(value, remaining[1..], out int written))
            throw new InvalidOperationException("Insufficient space for Base64 field.");
        remaining = remaining[(written + 1)..];
    }

    private static int DecodeField(ReadOnlySpan<char> field, Span<byte> destination, bool throwOnFormatError)
    {
        if (Convert.TryFromBase64Chars(field, destination, out int written))
            return written;

        if (!throwOnFormatError)
            return -1;

        // Distinguish a valid but oversized nonce or tag from malformed Base64.
        if (Base64.IsValid(field, out int length))
            return length;

        return Convert.FromBase64String(field.ToString()).Length;
    }

    private static void ValidateKeyMaterial(string keyMaterial)
    {
        if (keyMaterial.IsNullOrWhiteSpace())
            throw new ArgumentException("AES key material is required.", nameof(keyMaterial));
    }

    private static bool IsValidPrefix(string prefix) => !prefix.IsNullOrWhiteSpace() && !prefix.Contains(':');

    private static void ValidatePrefix(string prefix)
    {
        if (!IsValidPrefix(prefix))
            throw new ArgumentException("AES-GCM payload prefix is required and cannot contain ':'.", nameof(prefix));
    }

    private static bool IsValidAesKeyLength(int length)
    {
        return length is 16 or 24 or 32;
    }
}
