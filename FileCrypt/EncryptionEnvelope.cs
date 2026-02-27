using System;
using System.Collections.Generic;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text;
using System.Text.Json;
using static System.Runtime.InteropServices.JavaScript.JSType;

namespace FileCrypt
{

    public class EncryptionRecipientData
    {
        public string RecipientUser { get; set; } = "";
        public byte[] EncryptedAESKey { get; set; } = null!;

        public byte[] EncapsulatedKey { get; set; } = null!;

    }
    
    public class EncryptionEnvelope
    {
        public string SigningUser { get; set; } = "";
        public byte[] Signature { get; set; } = null!;

        public List<EncryptionRecipientData> EncryptedKeys { get; set; } = new List<EncryptionRecipientData>();

        //[ EnvelopeLength (int32) ]
        //[EncryptionEnvelope bytes]
        //[CipherText bytes]
        public byte[] CreatePayload(byte[] cipherText)
        {
            using var ms = new MemoryStream();
            using var writer = new BinaryWriter(ms);

            byte[] encryptionEnvelope = JsonSerializer.SerializeToUtf8Bytes(this);

            // 1️⃣ Write envelope length (4 bytes)
            writer.Write(encryptionEnvelope.Length);

            // 2️⃣ Write envelope bytes
            writer.Write(encryptionEnvelope);

            // 3️⃣ Write ciphertext bytes
            writer.Write(cipherText);

            return ms.ToArray();
        }

        public static (EncryptionEnvelope envelope, byte[] CipherText) ParsePayload(byte[] payload)
        {
            using var ms = new MemoryStream(payload);
            using var reader = new BinaryReader(ms);

            // 1️⃣ Read envelope length
            int envelopeLength = reader.ReadInt32();

            // 2️⃣ Read envelope
            byte[] envelopeBytes = reader.ReadBytes(envelopeLength);

            // 3️⃣ Remaining bytes = ciphertext
            byte[] cipherText = reader.ReadBytes((int)(ms.Length - ms.Position));

            EncryptionEnvelope envelope = JsonSerializer.Deserialize<EncryptionEnvelope>(envelopeBytes)!;

            return (envelope, cipherText);
        }

    }
}
