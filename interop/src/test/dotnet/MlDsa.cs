// ML-DSA-65 with .NET 10 or later, run as a file-based app: dotnet run MlDsa.cs -- <command> <dir>
//
//   supported  prints MLDsa.IsSupported (false where the platform has no ML-DSA, e.g. macOS)
//   keygen     writes public.der (SPKI) and private.der (PKCS #8)
//   sign       reads private.der and message; writes signature
//   verify     reads public.der, message and signature; exits with 1 unless verified
using System.Security.Cryptography;

var command = args[0];
if (command == "supported")
{
    Console.WriteLine(MLDsa.IsSupported);
    return 0;
}
var dir = args[1];
string File_(string name) => Path.Combine(dir, name);

switch (command)
{
    case "keygen":
    {
        using var key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
        File.WriteAllBytes(File_("public.der"), key.ExportSubjectPublicKeyInfo());
        File.WriteAllBytes(File_("private.der"), key.ExportPkcs8PrivateKey());
        return 0;
    }
    case "sign":
    {
        using var key = MLDsa.ImportPkcs8PrivateKey(File.ReadAllBytes(File_("private.der")));
        File.WriteAllBytes(File_("signature"), key.SignData(File.ReadAllBytes(File_("message"))));
        return 0;
    }
    case "verify":
    {
        using var key = MLDsa.ImportSubjectPublicKeyInfo(File.ReadAllBytes(File_("public.der")));
        var verified = key.VerifyData(File.ReadAllBytes(File_("message")), File.ReadAllBytes(File_("signature")));
        Console.WriteLine(verified ? "verified" : "not verified");
        return verified ? 0 : 1;
    }
    default:
        Console.Error.WriteLine($"unknown command: {command}");
        return 2;
}
