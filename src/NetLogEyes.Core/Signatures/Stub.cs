namespace NetLogEyes.Core.Signatures;
public sealed record CveSignature(string TemplateId, string Name, string Severity, IReadOnlyList<string> Cves, string Method, string Path, string? Query);
public static class CveSignatures { public static CveMatcher Current { get; set; } = new(Array.Empty<CveSignature>(), "none"); }
