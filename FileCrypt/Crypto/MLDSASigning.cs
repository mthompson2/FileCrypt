using CryptoDemo.Objects;
using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace CryptoFileDemo.Crypto
{
    public static class MLDSASigning
    {
        public static KeyPair GenerateKeyPair(string name)
        {
            using MLDsa dsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);


            KeyPair kp = new KeyPair() { Name = name, PublicKey = dsa.ExportMLDsaPublicKey(), PrivateKey = dsa.ExportMLDsaPrivateKey(), KeyPurpose = KeyPair.KeyPurposes.MLDsa };


            return kp;
        }


        public static byte[]  GenerateSignature(byte[] plainBytes, byte[] privateKey)
        {
            using MLDsa alg = MLDsa.ImportMLDsaPrivateKey(MLDsaAlgorithm.MLDsa65, privateKey);
            byte[] signatureBytes= alg.SignData(plainBytes);
            return signatureBytes;
        }

        public static bool Verify(byte[] plainBytes, byte[] signatureBytes, byte[] publicKey)
        {
            using MLDsa alg = MLDsa.ImportMLDsaPublicKey(MLDsaAlgorithm.MLDsa65, publicKey);
            bool isValid = alg.VerifyData(plainBytes, signatureBytes);
            return isValid;
        }
    }
}
