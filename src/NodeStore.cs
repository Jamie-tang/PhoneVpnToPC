using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace NetLink;

public sealed class AppState
{
    public List<NodeProfile> Nodes { get; set; } = new();
    public string? SelectedNodeId { get; set; }
    public string? PreferredInterface { get; set; }
    public TunnelMode Mode { get; set; } = TunnelMode.SystemProxy;
    public bool LanBypass { get; set; } = true;
    public bool DisableQuic { get; set; } = true;
    public bool AutoReconnect { get; set; } = true;
    public bool MinimizeToTray { get; set; } = true;
    public int SocksPort { get; set; } = 10808;
    public int HttpPort { get; set; } = 10809;

    public NodeProfile? GetSelectedNode()
    {
        if (Nodes.Count == 0) return null;
        return Nodes.FirstOrDefault(n => n.Id == SelectedNodeId) ?? Nodes[0];
    }

    public (int Added, int Updated) UpsertNodes(IEnumerable<NodeProfile> incoming)
    {
        int added = 0, updated = 0;
        foreach (var item in incoming)
        {
            TunnelConfig.ValidateNode(item.Outbound);
            var fp = item.FingerprintKey;
            var existing = Nodes.FirstOrDefault(n => n.FingerprintKey == fp);
            if (existing != null)
            {
                existing.Outbound = (JsonObject)item.Outbound.DeepClone();
                if (!string.IsNullOrWhiteSpace(item.Name)) existing.Name = item.Name;
                existing.ImportedAt = DateTimeOffset.UtcNow;
                SelectedNodeId = existing.Id;
                updated++;
            }
            else
            {
                var copy = new NodeProfile
                {
                    Id = string.IsNullOrWhiteSpace(item.Id) ? Guid.NewGuid().ToString("N") : item.Id,
                    Name = item.Name,
                    Outbound = (JsonObject)item.Outbound.DeepClone(),
                    LastLatencyMs = item.LastLatencyMs,
                    ImportedAt = item.ImportedAt
                };
                Nodes.Add(copy);
                SelectedNodeId = copy.Id;
                added++;
            }
        }
        return (added, updated);
    }
}

public sealed class NodeStore
{
    private readonly string path;
    private readonly bool allowLegacyMigration;

    public NodeStore(string? path = null)
    {
        allowLegacyMigration = path == null;
        this.path = path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "NetLink", "profiles.dat");
    }

    public AppState LoadState()
    {
        if (!File.Exists(path))
        {
            var migrated = TryMigrateLegacySingleNode();
            if (migrated != null)
            {
                var state = new AppState();
                state.UpsertNodes(new[] { migrated });
                try { SaveState(state); } catch { }
                return state;
            }
            return new AppState();
        }

        var plaintext = ProtectedData.Unprotect(File.ReadAllBytes(path), null, DataProtectionScope.CurrentUser);
        try
        {
            var json = Encoding.UTF8.GetString(plaintext);
            var root = JsonNode.Parse(json) as JsonObject
                ?? throw new InvalidDataException("配置文件格式无效。");

            // Support loading legacy single-outbound encrypted file directly if given an older path.
            if (root.ContainsKey("protocol") && root.ContainsKey("settings"))
            {
                var profile = TunnelConfig.ImportProfile(json);
                var single = new AppState();
                single.UpsertNodes(new[] { profile });
                return single;
            }

            var state = new AppState
            {
                SelectedNodeId = root["selectedNodeId"]?.ToString(),
                PreferredInterface = root["preferredInterface"]?.ToString(),
                Mode = Enum.TryParse<TunnelMode>(root["mode"]?.ToString(), true, out var m) ? m : TunnelMode.SystemProxy,
                LanBypass = root["lanBypass"]?.GetValue<bool>() ?? true,
                DisableQuic = root["disableQuic"]?.GetValue<bool>() ?? true,
                AutoReconnect = root["autoReconnect"]?.GetValue<bool>() ?? true,
                MinimizeToTray = root["minimizeToTray"]?.GetValue<bool>() ?? true,
                SocksPort = root["socksPort"]?.GetValue<int>() is >= 1024 and <= 65535 and var sp ? sp : 10808,
                HttpPort = root["httpPort"]?.GetValue<int>() is >= 1024 and <= 65535 and var hp ? hp : 10809
            };

            var repairedAny = false;
            if (root["nodes"] is JsonArray arr)
            {
                foreach (var item in arr)
                {
                    if (item is not JsonObject obj || obj["outbound"] is not JsonObject outbound) continue;
                    try
                    {
                        var clone = (JsonObject)outbound.DeepClone();
                        var before = clone.ToJsonString();
                        TunnelConfig.NormalizeOutbound(clone);
                        if (clone.ToJsonString() != before) repairedAny = true;
                        TunnelConfig.ValidateNode(clone);
                        state.Nodes.Add(new NodeProfile
                        {
                            Id = obj["id"]?.ToString() is { Length: > 0 } id ? id : Guid.NewGuid().ToString("N"),
                            Name = obj["name"]?.ToString() ?? TunnelConfig.GetEndpointDisplay(clone),
                            Outbound = clone,
                            LastLatencyMs = obj["lastLatencyMs"]?.GetValue<int?>(),
                            ImportedAt = DateTimeOffset.TryParse(obj["importedAt"]?.ToString(), out var dt) ? dt : DateTimeOffset.UtcNow
                        });
                    }
                    catch { }
                }
            }

            if (state.Nodes.Count > 0 && state.Nodes.All(n => n.Id != state.SelectedNodeId))
                state.SelectedNodeId = state.Nodes[0].Id;

            if (repairedAny)
            {
                try { SaveState(state); } catch { }
            }

            return state;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public void SaveState(AppState state)
    {
        var nodesArr = new JsonArray();
        foreach (var n in state.Nodes)
        {
            TunnelConfig.ValidateNode(n.Outbound);
            var item = new JsonObject
            {
                ["id"] = n.Id,
                ["name"] = n.Name,
                ["outbound"] = n.Outbound.DeepClone(),
                ["importedAt"] = n.ImportedAt.ToString("O")
            };
            if (n.LastLatencyMs.HasValue) item["lastLatencyMs"] = n.LastLatencyMs.Value;
            nodesArr.Add(item);
        }

        var root = new JsonObject
        {
            ["version"] = 2,
            ["selectedNodeId"] = state.SelectedNodeId,
            ["preferredInterface"] = state.PreferredInterface,
            ["mode"] = state.Mode.ToString(),
            ["lanBypass"] = state.LanBypass,
            ["disableQuic"] = state.DisableQuic,
            ["autoReconnect"] = state.AutoReconnect,
            ["minimizeToTray"] = state.MinimizeToTray,
            ["socksPort"] = state.SocksPort,
            ["httpPort"] = state.HttpPort,
            ["nodes"] = nodesArr
        };

        var plaintext = Encoding.UTF8.GetBytes(root.ToJsonString());
        byte[] encrypted;
        try
        {
            encrypted = ProtectedData.Protect(plaintext, null, DataProtectionScope.CurrentUser);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllBytes(temporary, encrypted);
            File.Move(temporary, path, true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
    }

    // Backward-compatible single-node helpers for tests.
    public JsonObject? Load() => LoadState().GetSelectedNode()?.Outbound;

    public void Save(JsonObject node)
    {
        TunnelConfig.ValidateNode(node);
        var state = new AppState();
        state.UpsertNodes(new[] { new NodeProfile { Name = TunnelConfig.GetEndpointDisplay(node), Outbound = (JsonObject)node.DeepClone() } });
        SaveState(state);
    }

    private NodeProfile? TryMigrateLegacySingleNode()
    {
        if (!allowLegacyMigration) return null;
        try
        {
            var legacyDir = Encoding.ASCII.GetString(Convert.FromBase64String("UGhvbmVWcG4="));
            var legacyPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                legacyDir, "last-node.dat");
            if (!File.Exists(legacyPath)) return null;
            var plaintext = ProtectedData.Unprotect(File.ReadAllBytes(legacyPath), null, DataProtectionScope.CurrentUser);
            try
            {
                var profile = TunnelConfig.ImportProfile(Encoding.UTF8.GetString(plaintext), "已迁移节点");
                return profile;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
        catch
        {
            return null;
        }
    }
}
