using CryptoDemo;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace CryptoFileDemo.Crypto
{
    public static class AESEncryption
    {
        // Tunables
        private const int SaltSize = 16;          // 128-bit
        private const int NonceSize = 12;         // 96-bit (recommended for GCM)
        private const int KeySize = 32;           // 256-bit AES key
        private const int TagSize = 16;           // 128-bit auth tag
  

        public static byte[] GenerateKey()
        {
            byte[] aesKey = RandomNumberGenerator.GetBytes(KeySize);


            // Call this to ensure the key is cleared from memory when we are done with it (This is a good idea for any sensitive data - Keys, Passwords, Plaintext etc...)
            //CryptographicOperations.ZeroMemory(aesKey);

            return aesKey;
        }


        public static string EncryptString(string plaintext, string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(SaltSize); // Some salt to add to the password - We need to apply the same salt when we derive the key for decryption, so we need to store it with the ciphertext

            byte[] keyBytes = StringHelpers.DeriveKeyFromPassword(password, salt);
            byte[] plainTextBytes = StringHelpers.ToUTF8ByesFromString(plaintext);

            byte[] cipherText = EncryptBytes(plainTextBytes, keyBytes);

            byte[] saltAndCipherText = Concat(salt, cipherText); // We need to store the salt with the ciphertext so we can derive the same key for decryption

            return StringHelpers.ToBase64String(saltAndCipherText);
        }

        public static string DecryptString(string cipherText, string password)
        {
            byte[] saltAndCipherTextBytes = StringHelpers.ToByesFromBase46String(cipherText);

            // Now extract the salt and cipher Text
            byte[] salt = Extract(saltAndCipherTextBytes, 0, SaltSize);
            byte[] cipherTextBytes = Extract(saltAndCipherTextBytes, SaltSize, saltAndCipherTextBytes.Length - SaltSize);

            byte[] keyBytes = StringHelpers.DeriveKeyFromPassword(password, salt);



            byte[] plainTextBytes = DecryptBytes(cipherTextBytes, keyBytes);

            return StringHelpers.FromUTF8BytesToString(plainTextBytes);
        }

        public static byte[] EncryptBytes(byte[] plaintext, byte[] key)
        {
            byte[] nonce = RandomNumberGenerator.GetBytes(NonceSize);
            byte[] ciphertext = new byte[plaintext.Length];
            byte[] tag = new byte[TagSize];

            using var aesGcm = new AesGcm(key, TagSize);
                aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
                return Concat(nonce, ciphertext, tag);
        }


        public static byte[] DecryptBytes(byte[] cipherText, byte[] key)
        {
            try
            {
                byte[] nonce = Extract(cipherText, 0, NonceSize);
                byte[] tag = Extract(cipherText, cipherText.Length - TagSize, TagSize);

                int ciphertextLen = cipherText.Length - (NonceSize + TagSize);
                
                byte[] ciphertext = Extract(cipherText, NonceSize, ciphertextLen);
                
                byte[] plaintextBytes = new byte[ciphertext.Length];
                
                using var aesGcm = new AesGcm(key, TagSize);
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintextBytes);
                return plaintextBytes;
            }
            catch (CryptographicException)
            {
                throw new CryptographicException("Invalid password or data was tampered with.");
            }

        }



        /// <summary>
        /// Join an array of byte arrays together
        /// </summary>
        /// <param name="arrays"></param>
        /// <returns></returns>
        private static byte[] Concat(params byte[][] arrays)
        {
            int len = 0;
            foreach (var a in arrays) len += a.Length;

            byte[] result = new byte[len];
            int pos = 0;
            foreach (var a in arrays)
            {
                Buffer.BlockCopy(a, 0, result, pos, a.Length);
                pos += a.Length;
            }
            return result;
        }


        /// <summary>
        /// Extract part of a byte array
        /// </summary>
        /// <param name="src"></param>
        /// <param name="offset"></param>
        /// <param name="length"></param>
        /// <returns></returns>
        private static byte[] Extract(byte[] src, int offset, int length)
        {
            byte[] result = new byte[length];
            Buffer.BlockCopy(src, offset, result, 0, length);
            return result;
        }

    }
}
