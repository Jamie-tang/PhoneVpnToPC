using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace PhoneVpn;

public sealed class NodeStore
{
    private readonly string path;

    public NodeStore(string? path = null)
    {
        this.path = path ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PhoneVpn", "last-node.dat");
    }

    public JsonObject? Load()
    {
        if (!File.Exists(path)) return null;
        var plaintext = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        try { return TunnelConfig.Import(Encoding.UTF8.GetString(plaintext)); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    public void Save(JsonObject node)
    {
        TunnelConfig.ValidateNode(node);
        var plaintext = Encoding.UTF8.GetBytes(node.ToJsonString());
        byte[] encrypted;
        try { encrypted = ProtectedData.Protect(plaintext, null, DataProtectionScope.CurrentUser); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temporary, encrypted);
            File.Move(temporary, path, true);
        }
        finally { File.Delete(temporary); }
    }
}
