// ML-KEM-768 with .NET 10 or later, run as a file-based app: dotnet run MlKem.cs -- <command> <dir>
//
//   supported  prints MLKem.IsSupported (false where the platform has no ML-KEM, e.g. macOS)
//   keygen     writes public.der (SPKI) and private.der (PKCS #8)
//   encap      reads public.der; writes ciphertext and secret
//   decap      reads private.der and ciphertext; writes secret
using System.Security.Cryptography;

var command = args[0];
if (command == "supported")
{
    Console.WriteLine(MLKem.IsSupported);
    return 0;
}
var dir = args[1];
string File_(string name) => Path.Combine(dir, name);

switch (command)
{
    case "keygen":
    {
        using var key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
        File.WriteAllBytes(File_("public.der"), key.ExportSubjectPublicKeyInfo());
        File.WriteAllBytes(File_("private.der"), key.ExportPkcs8PrivateKey());
        return 0;
    }
    case "encap":
    {
        using var key = MLKem.ImportSubjectPublicKeyInfo(File.ReadAllBytes(File_("public.der")));
        key.Encapsulate(out var ciphertext, out var secret);
        File.WriteAllBytes(File_("ciphertext"), ciphertext);
        File.WriteAllBytes(File_("secret"), secret);
        return 0;
    }
    case "decap":
    {
        using var key = MLKem.ImportPkcs8PrivateKey(File.ReadAllBytes(File_("private.der")));
        File.WriteAllBytes(File_("secret"), key.Decapsulate(File.ReadAllBytes(File_("ciphertext"))));
        return 0;
    }
    default:
        Console.Error.WriteLine($"unknown command: {command}");
        return 2;
}
