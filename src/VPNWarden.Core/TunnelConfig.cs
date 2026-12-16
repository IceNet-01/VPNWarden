using System.Text.RegularExpressions;

namespace VPNWarden.Core;

/// <summary>Checks a WireGuard config file before it is stored.</summary>
public static partial class TunnelConfig
{
    public const int MaxLength = 64 * 1024;

    // WireGuard for Windows has the same rules.
    [GeneratedRegex(@"^[a-zA-Z0-9_=+.-]{1,32}\z")]
    private static partial Regex NameFormat();
    [GeneratedRegex(@"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|\z)", RegexOptions.IgnoreCase)]
    private static partial Regex Reserved();
    [GeneratedRegex(@"[^a-zA-Z0-9_=+.-]+")]
    private static partial Regex NotAllowed();

    public static bool IsValidName(string name) =>
        NameFormat().IsMatch(name) && !Reserved().IsMatch(name) && !name.StartsWith('.') && !name.EndsWith('.');

    /// <summary>Turns a file name into a tunnel name WireGuard accepts.</summary>
    public static string SuggestName(string path)
    {
        var name = NotAllowed().Replace(Path.GetFileNameWithoutExtension(path), "-");
        name = name[..Math.Min(name.Length, 32)].Trim('.', '-');
        return IsValidName(name) ? name : "VPN";
    }

    /// <summary>
    /// Returns the config without PreUp, PostUp, PreDown and PostDown, which run commands as SYSTEM.
    /// Throws with a readable message if it isn't a usable config.
    /// </summary>
    public static string Clean(string text, out bool skippedCommands)
    {
        if (text.Length > MaxLength) throw new InvalidDataException("That file is too big to be a WireGuard config.");
        var kept = new List<string>();
        var section = "";
        int interfaces = 0, peers = 0, peerKeys = 0, endpoints = 0;
        var privateKey = false;
        skippedCommands = false;
        foreach (var line in text.TrimStart('﻿').ReplaceLineEndings("\n").Split('\n'))
        {
            var content = line.Split('#')[0].Trim();
            if (content.StartsWith('['))
            {
                section = content.ToLowerInvariant();
                if (section == "[interface]") interfaces++;
                else if (section == "[peer]") peers++;
                else throw new InvalidDataException($"This isn't a WireGuard config: it has an unknown section, {content}.");
            }
            else if (content.Length > 0)
            {
                var parts = content.Split('=', 2, StringSplitOptions.TrimEntries);
                if (section == "" || parts.Length != 2) throw new InvalidDataException("This isn't a WireGuard config file.");
                switch (section, parts[0].ToLowerInvariant())
                {
                    case ("[interface]", "preup" or "postup" or "predown" or "postdown"):
                        skippedCommands = true;
                        continue;
                    case ("[interface]", "privatekey"): privateKey = IsKey(parts[1]); break;
                    case ("[peer]", "publickey") when IsKey(parts[1]): peerKeys++; break;
                    case ("[peer]", "endpoint") when parts[1].Length > 0: endpoints++; break;
                }
            }
            kept.Add(line);
        }
        if (interfaces != 1 || !privateKey) throw new InvalidDataException("This config has no valid private key, so it can't connect.");
        if (peers == 0 || peerKeys != peers) throw new InvalidDataException("This config has no valid server key, so it can't connect.");
        if (endpoints == 0) throw new InvalidDataException("This config doesn't say which server to connect to (Endpoint).");
        return string.Join("\r\n", kept);
    }

    private static bool IsKey(string value)
    {
        Span<byte> key = stackalloc byte[33];
        return value.Length == 44 && Convert.TryFromBase64String(value, key, out var length) && length == 32;
    }
}
