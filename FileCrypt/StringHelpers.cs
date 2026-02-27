using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;

namespace CryptoDemo
{
    public static class StringHelpers
    {
        private const int Iterations = 200_000;
        private const int KeySize = 32;           // 256-bit AES key


        public static byte[] ToUTF8ByesFromString(string str)
        {
            return UTF8Encoding.UTF8.GetBytes(str);
        }

        public static string FromUTF8BytesToString(byte[] bytes)
        {
            return UTF8Encoding.UTF8.GetString(bytes);
        }

        public static byte[] ToByesFromBase46String(string str)
        {
            return Convert.FromBase64String(str);
        }

        public static string ToBase64String(byte[] bytes)
        {
            return Convert.ToBase64String(bytes);
        }

        /// <summary>
        /// Take a password string and return a dertministic array of bytes that can be used as a key 
        /// </summary>
        /// <param name="password"></param>
        /// <param name="salt"></param>
        /// <returns></returns>
        public static byte[] DeriveKeyFromPassword(string password, byte[] salt)
        {         
            byte[] keyBytes= Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeySize);
            return keyBytes;
        }
    }
}
