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
    [Verb("encrypt", HelpText = "Encrypts a file using all of the public keys in the provided keystore")]
    public class EncryptFile : Command
    {
        [Option('f', "filepath", Required = true, HelpText = "File to decrypt.")]
        public string FilePath { get; set; } = "";


        [Option('k', "keystore", Required = true, HelpText = "Keystore to use for the encryption")]
        public string KeyStoreFilePath { get; set; } = "";


        public override void Execute()
        {
            KeyStore ks = KeyStore.Load(KeyStoreFilePath);

            // First we need to use an AES Key to encrypt the file.  We will generate a random key for this purpose.
            byte[] aesKey = AESEncryption.GenerateKey();
            byte[] inputBytes = File.ReadAllBytes(FilePath);
            byte[] cipherText = AESEncryption.EncryptBytes(inputBytes, aesKey);

            // Now we need to encrypt the AES key using the recipients public key(s) from the keystore.  We will create a separate encrypted key for each recipient in the keystore and store those with the ciphertext.

            EncryptionEnvelope envelope = new EncryptionEnvelope();
            
            foreach(var kp in ks.KeyPairs)
            {
                if ((kp.PublicKey != null) && (kp.KeyPurpose == KeyPair.KeyPurposes.MLKem )) // Include each user - Including Bob or he wont be able to decrypt his own files!
                {
                    if (kp.KeyPurpose == KeyPair.KeyPurposes.MLKem)
                    {
                        (byte[] encapsulatedKey, byte[] sharedAESKey) = MLKEMEncryption.Encapsulate(kp.PublicKey);

                        byte[] aesKeyEncryptedForuser = AESEncryption.EncryptBytes(aesKey, sharedAESKey);
                        envelope.EncryptedKeys.Add(new EncryptionRecipientData() { RecipientUser = kp.Name, EncapsulatedKey = encapsulatedKey, EncryptedAESKey = aesKeyEncryptedForuser });
                    }
                }
            }


            // No Signed the Encrypted Data
            envelope.SigningUser= ks.Name;
            envelope.Signature = MLDSASigning.GenerateSignature(cipherText, ks.GetMyPrivateKeyFor(KeyPair.KeyPurposes.MLDsa));


            // We now have an envelope which contains the AES key encrypted for each recipient in the keystore, and we have the file encrypted with AES.  We can now save the envelope and the ciphertext to disk.
            // We will save the envelope as a block of binary at the start of the file, followed by the ciphertext.
            // We will also save the length of the envelope at the start of the file so we know how much to read to get the envelope when we go to decrypt.
            byte[] encryptedDataBytes = envelope.CreatePayload(cipherText);

            System.IO.File.WriteAllBytes(FilePath + ".enc", encryptedDataBytes);


            Console.WriteLine($"File encrypted and saved to {FilePath}.enc for the following recipients");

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
