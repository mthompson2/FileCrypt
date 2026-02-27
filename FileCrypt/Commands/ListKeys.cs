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
    [Verb("listkeys", HelpText = "Lists the keys in a key store.")]
    public class ListKeys : Command
    {

        [Option('f', "filepath", Required = true, HelpText = "Path to store the users data.")]
        public string FilePath { get; set; } = "";

        public override void Execute()
        {
            KeyStore ks = KeyStore.Load(FilePath);

            var table = new Table();

            // Add columns
            table.AddColumn("Name");
            table.AddColumn("Purpose");
            table.AddColumn("Has Public Key");
            table.AddColumn("Has Private Key");

            foreach (var kp in ks.KeyPairs)
            {
                table.AddRow(kp.Name, kp.KeyPurpose.ToString(), (kp.PublicKey != null).ToString(), (kp.PrivateKey != null).ToString());
            }


            AnsiConsole.Write(table);

        }
    }
}
