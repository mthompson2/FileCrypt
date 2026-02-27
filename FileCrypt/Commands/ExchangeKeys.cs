using CommandLine;
using CryptoDemo.Objects;
using CryptoFileDemo.Crypto;
using Spectre.Console;
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;

namespace FileCrypt.Commands
{
    [Verb("exchangekeys", HelpText = "Lod public keys to a keystore")]
    public class ExchangeKeys : Command
    {

        [Option('f', "filepath", Required = true, HelpText = "Path to store the users data.")]
        public string FilePath { get; set; } = "";

        [Option('p', "publickeyfilepath", Required = true, HelpText = "Path to Get the public from.")]
        public string PublicFilePath { get; set; } = "";

        public override void Execute()
        {
            KeyStore myKeyStore = KeyStore.Load(FilePath);
            KeyStore publicKeyStore = KeyStore.Load(PublicFilePath);

            try
            {
                myKeyStore.Add(publicKeyStore.Name, publicKeyStore.GetPublicKeyFor(publicKeyStore.Name, KeyPair.KeyPurposes.MLKem), KeyPair.KeyPurposes.MLKem);
                myKeyStore.Add(publicKeyStore.Name, publicKeyStore.GetPublicKeyFor(publicKeyStore.Name, KeyPair.KeyPurposes.MLDsa), KeyPair.KeyPurposes.MLDsa);

                myKeyStore.Save(FilePath);
                Console.WriteLine($"Public keys from {PublicFilePath} added to {FilePath}");
            }
            catch (Exception ex)
            {
                Console.WriteLine(ex.Message);
                return;
            }
           

            var table = new Table();
            // Add columns
            table.AddColumn("Name");
            table.AddColumn("Purpose");
            table.AddColumn("Has Public Key");
            table.AddColumn("Has Private Key");

            foreach (var kp in myKeyStore.KeyPairs)
            {
                table.AddRow(kp.Name, kp.KeyPurpose.ToString(), (kp.PublicKey != null).ToString(), (kp.PrivateKey != null).ToString());
            }


            AnsiConsole.Write(table);

        }
    }
}
