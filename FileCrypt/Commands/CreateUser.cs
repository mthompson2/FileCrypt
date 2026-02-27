using CommandLine;
using CryptoDemo.Objects;
using CryptoFileDemo.Crypto;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace FileCrypt.Commands
{
    [Verb("createuser", HelpText = "Creates a new user with a MLKEM key pair and a MLDSA key pair.")]
    public class CreateUser : Command
    {

        [Option('u', "user", Required = true, HelpText = "Name of the user to creare.")]
        public string Username { get; set; } = "";

        [Option('f', "filepath", Required = true, HelpText = "Path to store the users data.")]
        public string FilePath { get; set; } = "";

        public override void Execute()
        {
            KeyStore ks = new KeyStore(Username);

            KeyPair kp = MLKEMEncryption.GenerateKeyPair(Username);
            ks.Add(kp.Name, kp.PublicKey, kp.PrivateKey, KeyPair.KeyPurposes.MLKem);

            KeyPair kp2 = MLDSASigning.GenerateKeyPair(Username);
            ks.Add(kp2.Name, kp2.PublicKey, kp2.PrivateKey, KeyPair.KeyPurposes.MLDsa);

            ks.Save(FilePath);


            Console.WriteLine($"User {Username} created with MLKEM and MLDSA key pairs.  Data saved to {FilePath}");
        }
    }
}
