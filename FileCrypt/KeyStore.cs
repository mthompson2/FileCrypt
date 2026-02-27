using System;
using System.Collections.Generic;
using System.Reflection.Metadata.Ecma335;
using System.Text;
using static CryptoDemo.Objects.KeyPair;

namespace CryptoDemo.Objects
{

    public class KeyPair
    {
        public enum KeyPurposes
        {
            MLDsa,
            MLKem,
            RSA,
            AES
        }

        public KeyPurposes KeyPurpose { get; set; } = KeyPurposes.MLKem;

        public string Name { get; set; } = "";

        public byte[] PublicKey { get; set; } = null!;
        public byte[] PrivateKey { get; set; } = null!;
    }


    public class KeyStore
    {
      

        public KeyStore()
        {

        }

        public KeyStore(string name)
        {
            Name = name;
        }

        public List<KeyPair> KeyPairs { get; set; } = new List<KeyPair>();

        public string Name { get; set; } = "";// This is the name associated with the private key in this keystore.  We need this to know which public key in the dictionary is our own public key.


        /// <summary>
        /// Add a Public and Private Key
        /// </summary>
        /// <param name="name"></param>
        /// <param name="publicKey"></param>
        /// <param name="privateKey"></param>
        /// <param name="purpose"></param>
        public void Add(string name, byte[] publicKey, byte[] privateKey, KeyPurposes purpose)
        {
            KeyPairs.Add(new KeyPair() { Name = name, PublicKey = publicKey, PrivateKey=privateKey, KeyPurpose=purpose });
        }


        /// <summary>
        /// Add a Public Key Only
        /// </summary>
        /// <param name="name"></param>
        /// <param name="publicKey"></param>
        /// <param name="purpose"></param>
        public void Add(string name, byte[] publicKey, KeyPurposes purpose)
        {
            if (KeyPairs.Any(kp => kp.Name == name && kp.KeyPurpose == purpose))
            {
                throw new Exception($"A public key for {name} with purpose {purpose} already exists in the keystore.");
            }

            Add(name, publicKey, null!, purpose);
        }


        public byte[] GetMyPrivateKeyFor(KeyPurposes p)
        {
            return KeyPairs.Where(kp => kp.Name == Name && kp.KeyPurpose == p).First().PrivateKey;
        }

        public byte[] GetMyPublicKeyFor(KeyPurposes p)
        {
            return KeyPairs.Where(kp => kp.Name == Name && kp.KeyPurpose == p).First().PublicKey;
        }

        public byte[] GetPublicKeyFor(string name, KeyPurposes p)
        {
            return KeyPairs.Where(kp => kp.Name == name && kp.KeyPurpose == p).First().PublicKey;
        }


        public void Save(string filePath)
        {
            string json = System.Text.Json.JsonSerializer.Serialize(this);
            System.IO.File.WriteAllText(filePath, json);
        }


        public static KeyStore Load(string filePath)
        {
            string json = System.IO.File.ReadAllText(filePath);
            KeyStore keyStore = System.Text.Json.JsonSerializer.Deserialize<KeyStore>(json) ?? throw new Exception("Failed to deserialize keystore");
            return keyStore;
        }
    }
}