using CommandLine;
using FileCrypt.Commands;
using System.Net.NetworkInformation;

Command c = (Command)Parser.Default.ParseArguments<CreateUser, ListKeys, ExchangeKeys, EncryptFile, DecryptFile, WhoCanDecrypt>(args).Value;

if (c!=null)
{
    c.Execute();
}
else
{
    Console.WriteLine("No command provided.");
    return;
}

