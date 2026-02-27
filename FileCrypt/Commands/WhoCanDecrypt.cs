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
    [Verb("who", HelpText = "Encrypts a file using all of the public keys in the provided keystore")]
    public class WhoCanDecrypt : Command
    {
        [Option('f', "filepath", Required = true, HelpText = "File to encrypt.")]
        public string FilePath { get; set; } = "";



        public override void Execute()
        {
       
            byte[] encryptedPayload = File.ReadAllBytes(FilePath);

            // First we need to extract the envelope and the ciphertext from the file.  We will read the length of the envelope from the start of the file, then read the envelope, then read the ciphertext.
            (EncryptionEnvelope envelope, byte[] cipherText) = EncryptionEnvelope.ParsePayload(encryptedPayload);

            var table = new Table();

            // Add columns
            table.AddColumn("Name");

            foreach (var kp in envelope.EncryptedKeys)
            {
                table.AddRow(kp.RecipientUser);
            }


            AnsiConsole.Write(table);
        }
    }
}
