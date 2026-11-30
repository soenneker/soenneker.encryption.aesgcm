using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using Soenneker.Extensions.String;
using Soenneker.Hashing.Sha256;

namespace Soenneker.Encryption.AesGcm;

/// <summary>
/// A .NET utility wrapping AES-GCM BCL for symmetric encryption.
/// </summary>
public static class AesGcmUtil
{
    private static readonly Sha256HashingUtil _sha256 = new();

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

        byte[] plaintextBytes = plaintext.ToBytes();
        byte[]? associatedDataBytes = associatedData is null ? null : associatedData.ToBytes();
        byte[]? key = null;

        try
        {
            key = BuildKey(keyMaterial);

            AesGcmEncryptedPayload payload = associatedDataBytes is null
                ? EncryptWithKey(plaintextBytes, key, ReadOnlySpan<byte>.Empty)
                : EncryptWithKey(plaintextBytes, key, associatedDataBytes);

            return Encode(payload, prefix);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintextBytes);

            if (associatedDataBytes is not null)
                CryptographicOperations.ZeroMemory(associatedDataBytes);

            if (key is not null)
                CryptographicOperations.ZeroMemory(key);
        }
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

        AesGcmEncryptedPayload payload = Decode(encryptedValue, expectedPrefix);
        byte[]? associatedDataBytes = associatedData is null ? null : associatedData.ToBytes();
        byte[]? key = null;
        byte[]? plaintextBytes = null;

        try
        {
            key = BuildKey(keyMaterial);
            plaintextBytes = associatedDataBytes is null
                ? DecryptWithKey(payload, key, ReadOnlySpan<byte>.Empty)
                : DecryptWithKey(payload, key, associatedDataBytes);

            return Encoding.UTF8.GetString(plaintextBytes);
        }
        finally
        {
            if (plaintextBytes is not null)
                CryptographicOperations.ZeroMemory(plaintextBytes);

            if (associatedDataBytes is not null)
                CryptographicOperations.ZeroMemory(associatedDataBytes);

            if (key is not null)
                CryptographicOperations.ZeroMemory(key);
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
            plaintext = Decrypt(encryptedValue, keyMaterial, associatedData, expectedPrefix);
            return true;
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
        byte[] key = BuildKey(keyMaterial);

        try
        {
            return EncryptWithKey(plaintext, key, associatedData);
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

        byte[] key = BuildKey(keyMaterial);

        try
        {
            return DecryptWithKey(payload, key, associatedData);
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

        Span<byte> decoded = stackalloc byte[32];
        try
        {
            if (Convert.TryFromBase64String(keyMaterial, decoded, out int written) && IsValidAesKeyLength(written))
                return decoded[..written].ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(decoded);
        }

        byte[] keyMaterialBytes = keyMaterial.ToBytes();

        try
        {
            return _sha256.Hash(keyMaterialBytes);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyMaterialBytes);
        }
    }

    /// <summary>
    /// Builds a usable AES key from configured key material bytes.
    /// </summary>
    /// <param name="keyMaterial">Key bytes used by the cryptographic operation.</param>
    /// <returns>The resulting byte[].</returns>
    public static byte[] BuildKey(ReadOnlySpan<byte> keyMaterial)
    {
        if (keyMaterial.IsEmpty)
            throw new ArgumentException("AES key material is required.", nameof(keyMaterial));

        if (IsValidAesKeyLength(keyMaterial.Length))
            return keyMaterial.ToArray();

        return _sha256.Hash(keyMaterial);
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

    private static string Encode(AesGcmEncryptedPayload payload, string prefix)
    {
        payload.Validate();

        int length = checked(prefix.Length + 3 + Base64.GetMaxEncodedToUtf8Length(payload.Nonce.Length) +
            Base64.GetMaxEncodedToUtf8Length(payload.Ciphertext.Length) + Base64.GetMaxEncodedToUtf8Length(payload.Tag.Length));
        return string.Create(length, (prefix, payload), static (destination, state) =>
        {
            state.prefix.AsSpan().CopyTo(destination);
            destination = destination[state.prefix.Length..];
            WriteField(ref destination, state.payload.Nonce);
            WriteField(ref destination, state.payload.Ciphertext);
            WriteField(ref destination, state.payload.Tag);
        });

        static void WriteField(ref Span<char> remaining, byte[] value)
        {
            remaining[0] = ':';
            if (!Convert.TryToBase64Chars(value, remaining[1..], out int written))
                throw new InvalidOperationException("Insufficient space for Base64 field.");
            remaining = remaining[(written + 1)..];
        }
    }

    private static AesGcmEncryptedPayload Decode(string encryptedValue, string expectedPrefix)
    {
        if (encryptedValue.IsNullOrWhiteSpace())
            throw new ArgumentException("AES-GCM encrypted value is required.", nameof(encryptedValue));

        ValidatePrefix(expectedPrefix);

        ReadOnlySpan<char> value = encryptedValue;
        Span<Range> parts = stackalloc Range[5];

        if (value.Split(parts, ':') != 4 || !value[parts[0]].SequenceEqual(expectedPrefix))
            throw new FormatException("AES-GCM payload is not in a supported encrypted format.");

        byte[] nonce = DecodeField(value[parts[1]]);
        byte[] ciphertext = DecodeField(value[parts[2]]);
        byte[] tag = DecodeField(value[parts[3]]);

        var payload = new AesGcmEncryptedPayload(nonce, ciphertext, tag);
        payload.Validate();

        return payload;
    }

    private static byte[] DecodeField(ReadOnlySpan<char> field)
    {
        if (Base64.IsValid(field, out int length))
        {
            if (length == 0) return [];
            byte[] bytes = new byte[length];
            if (Convert.TryFromBase64Chars(field, bytes, out _))
                return bytes;
        }
        // Preserve Convert's acceptance rules and exception behavior for noncanonical input.
        return Convert.FromBase64String(field.ToString());
    }

    private static void ValidateKeyMaterial(string keyMaterial)
    {
        if (keyMaterial.IsNullOrWhiteSpace())
            throw new ArgumentException("AES key material is required.", nameof(keyMaterial));
    }

    private static void ValidatePrefix(string prefix)
    {
        if (prefix.IsNullOrWhiteSpace() || prefix.ContainsAny(':'))
            throw new ArgumentException("AES-GCM payload prefix is required and cannot contain ':'.", nameof(prefix));
    }

    private static bool IsValidAesKeyLength(int length)
    {
        return length is 16 or 24 or 32;
    }
}
