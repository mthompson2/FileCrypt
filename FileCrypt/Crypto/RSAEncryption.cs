using CryptoDemo.Objects;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace CryptoFileDemo.Crypto
{
    public static class RSAEncryption
    {
        public static KeyPair GenerateKeyPair(string name)
        {
            using var rsa = System.Security.Cryptography.RSA.Create(2048);
            KeyPair kp = new KeyPair() { Name = name, PublicKey = rsa.ExportRSAPublicKey(), PrivateKey = rsa.ExportRSAPrivateKey(), KeyPurpose = KeyPair.KeyPurposes.RSA};
            return kp;
        }


        public static byte[] Encrypt(byte[] plainBytes, byte[] publicKey)
        {
            using var rsa = System.Security.Cryptography.RSA.Create();
            rsa.ImportRSAPublicKey(publicKey, out _);
            byte[] cipherBytes = rsa.Encrypt(plainBytes, RSAEncryptionPadding.OaepSHA256);
            return cipherBytes;
        }



        public static byte[] Decrypt(byte[] ciphertext, byte[] privateKey)
        {
            using var rsa = System.Security.Cryptography.RSA.Create();
            rsa.ImportRSAPrivateKey(privateKey, out _);
            byte[] decryptedBytes = rsa.Decrypt(ciphertext, RSAEncryptionPadding.OaepSHA256);
            return decryptedBytes;
        }

        public static byte[] Sign(byte[] bytesToSign, byte[] privateKey)
        {
            using var rsa = System.Security.Cryptography.RSA.Create();
            rsa.ImportRSAPrivateKey(privateKey, out _);
            byte[] decryptedBytes = rsa.SignData(bytesToSign, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            return decryptedBytes;
        }

        public static bool Verify(byte[] bytesToVerify, byte[] signatureBytes, byte[] publicKey)
        {
            using var rsa = System.Security.Cryptography.RSA.Create();
            rsa.ImportRSAPublicKey(publicKey, out _);
            bool isValid = rsa.VerifyData(bytesToVerify, signatureBytes, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
            return isValid;
        }




    }
}
