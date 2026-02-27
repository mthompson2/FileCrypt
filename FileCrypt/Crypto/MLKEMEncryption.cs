using CryptoDemo.Objects;
using System;
using System.Collections.Generic;
using System.Runtime.Intrinsics.X86;
using System.Security.Cryptography;
using System.Text;

namespace CryptoFileDemo.Crypto
{
    public class MLKEMEncryption
    {
        public static KeyPair GenerateKeyPair(string name)
        {

            using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);

            KeyPair kp = new KeyPair() { Name = name, PublicKey = kem.ExportEncapsulationKey(), PrivateKey = kem.ExportDecapsulationKey(), KeyPurpose= KeyPair.KeyPurposes.MLKem };

            return kp;
        }




        public static (byte[] encryptedKey, byte[] cipherText) Encrypt(byte[] plainText, byte[] recipientPublicKey)
        {
            using MLKem kem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, recipientPublicKey);
            kem.Encapsulate(out byte[] encryptedKeyToSendToRecipient, out byte[] sharedSecret);


            // NIST guidance: hash KEM output before use
            sharedSecret = SHA256.HashData(sharedSecret);

            // Cipher Text Should be shared with the recipient.  The shared secret should be used to encrypt the actual data using a symmetric encryption algorithm like AES.
            byte[] cipherText = AESEncryption.EncryptBytes(plainText, sharedSecret);

            return (encryptedKeyToSendToRecipient, cipherText);

        }

        public static byte[] Decrypt(byte[] cipherText, byte[] encryptedKeyFromSender, byte[] myPrivateKey)
        {
            using MLKem kem = MLKem.ImportDecapsulationKey(MLKemAlgorithm.MLKem768, myPrivateKey);
            byte[] sharedSecret = kem.Decapsulate(encryptedKeyFromSender);
           
            // NIST guidance: hash KEM output before use
            sharedSecret = SHA256.HashData(sharedSecret);

            // Use the shared secret to decrypt the cipher text using a symmetric encryption algorithm like AES.
            byte[] decryptedBytes = AESEncryption.DecryptBytes(cipherText, sharedSecret);
            return decryptedBytes;
        }


        public static (byte[] encapsulatedKey, byte[] sharedSecret) Encapsulate(byte[] recipientPublicKey)
        {
            using MLKem kem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem768, recipientPublicKey);
            kem.Encapsulate(out byte[] encryptedKeyToSendToRecipient, out byte[] sharedSecret);
            // NIST guidance: hash KEM output before use
            sharedSecret = SHA256.HashData(sharedSecret);
            return (encryptedKeyToSendToRecipient, sharedSecret);
        }

        public static byte[] Decapsulate(byte[] encryptedKeyFromSender, byte[] myPrivateKey)
        {
            using MLKem kem = MLKem.ImportDecapsulationKey(MLKemAlgorithm.MLKem768, myPrivateKey);
            byte[] sharedSecret = kem.Decapsulate(encryptedKeyFromSender);
            // NIST guidance: hash KEM output before use
            sharedSecret = SHA256.HashData(sharedSecret);
            return sharedSecret;
        }
    }
}
