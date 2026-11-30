"""AuthLens - SPF / DKIM / DMARC toolkit: header analyzer, key manager, signer, DNS linter."""
import argparse
import json
import re
import sys
from email import message_from_string
from email.utils import parseaddr
from pathlib import Path

PENALTIES = {  # (protocol, result) -> points lost from the 100-point trust score
    ("spf", "fail"): 30, ("spf", "softfail"): 15, ("spf", "none"): 15,
    ("dkim", "fail"): 30, ("dkim", "none"): 15,
    ("dmarc", "fail"): 30, ("dmarc", "none"): 10,
}
SECOND_LEVEL = {"co", "com", "org", "gov", "ac", "net"}


def org_domain(domain: str) -> str:
    """Approximate organizational domain (relaxed alignment); swap in tldextract for production."""
    parts = domain.lower().strip(".").split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _domain(addr: str) -> str:
    return parseaddr(addr)[1].rpartition("@")[2].lower()


def analyze(raw: str) -> dict:
    """Parse a raw header block into an authentication summary with score and findings."""
    msg = message_from_string(raw)
    if not msg.get("From"):
        raise ValueError("No valid email headers found. Paste the full raw header (it must include a 'From:' line).")
    ar = " ".join(msg.get_all("Authentication-Results", []))
    results = {p: (m.group(1).lower() if (m := re.search(rf"\b{p}=(\w+)", ar)) else "none")
               for p in ("spf", "dkim", "dmarc")}

    from_dom = _domain(msg.get("From", ""))
    mailfrom = _domain(msg.get("Return-Path", ""))
    dkim_doms = [m.lower() for s in msg.get_all("DKIM-Signature", [])
                 for m in re.findall(r"\bd=([^;\s]+)", s)]
    aligned = {
        "spf": bool(mailfrom) and org_domain(mailfrom) == org_domain(from_dom),
        "dkim": any(org_domain(d) == org_domain(from_dom) for d in dkim_doms),
    }

    score, findings = 100, []
    for proto, res in results.items():
        loss = PENALTIES.get((proto, res), 0)
        if loss:
            score -= loss
            findings.append(f"{proto.upper()} result is '{res}' (-{loss})")
    if results["spf"] == "pass" and not aligned["spf"]:
        score -= 10
        findings.append("SPF passed but Return-Path domain does not align with From (-10)")
    if results["dkim"] == "pass" and not aligned["dkim"]:
        score -= 10
        findings.append("DKIM passed but signing domain does not align with From (-10)")
    reply_dom = _domain(msg.get("Reply-To", ""))
    if reply_dom and org_domain(reply_dom) != org_domain(from_dom):
        score -= 15
        findings.append(f"Reply-To domain ({reply_dom}) differs from From domain (-15)")

    score = max(score, 0)
    verdict = "TRUSTED" if score >= 80 else "SUSPICIOUS" if score >= 50 else "LIKELY SPOOFED"
    return {"from_domain": from_dom, "return_path_domain": mailfrom, "dkim_domains": dkim_doms,
            "results": results, "aligned": aligned, "hops": len(msg.get_all("Received", [])),
            "score": score, "verdict": verdict, "findings": findings or ["No issues found"]}


def generate_keys(domain: str, selector: str, outdir: Path) -> str:
    """Create an RSA-2048 DKIM key pair; return the DNS TXT record for the public key."""
    from base64 import b64encode
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    outdir.mkdir(parents=True, exist_ok=True)
    priv = outdir / f"{selector}.private.pem"
    priv.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                       serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    priv.chmod(0o600)
    pub = key.public_key().public_bytes(serialization.Encoding.DER,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return f'{selector}._domainkey.{domain}. IN TXT "v=DKIM1; k=rsa; p={b64encode(pub).decode()}"'


def sign_message(raw: bytes, domain: str, selector: str, key_file: Path) -> bytes:
    import dkim
    sig = dkim.sign(raw, selector.encode(), domain.encode(), key_file.read_bytes())
    return sig + raw


def verify_message(raw: bytes) -> bool:
    import dkim
    return dkim.verify(raw)


def build_zone(domain: str, ips: list, selector: str, dkim_txt: str, phase: str, rua: str) -> str:
    """Emit SPF + DKIM + DMARC records. DMARC phase: monitor -> quarantine -> reject."""
    policy = {"monitor": "p=none", "quarantine": "p=quarantine; pct=25", "reject": "p=reject"}[phase]
    spf = " ".join(f"ip4:{i}" for i in ips)
    return "\n".join([
        f'{domain}. IN TXT "v=spf1 {spf} -all"',
        dkim_txt,
        f'_dmarc.{domain}. IN TXT "v=DMARC1; {policy}; rua=mailto:{rua}; adkim=s; aspf=s"',
    ])


def lint_dns(domain: str, selector: str) -> list:
    """Look up live records and flag weak configuration."""
    import dns.resolver

    def txt(name):
        try:
            return ["".join(s.decode() for s in r.strings) for r in dns.resolver.resolve(name, "TXT")]
        except Exception:
            return []

    out = []
    spf = next((t for t in txt(domain) if t.startswith("v=spf1")), None)
    out.append("SPF: missing" if not spf else
               f"SPF: {'OK strict (-all)' if '-all' in spf else 'WEAK - use -all' if '~all' in spf or '?all' in spf else 'no all-mechanism'}")
    dmarc = next((t for t in txt(f"_dmarc.{domain}") if t.startswith("v=DMARC1")), None)
    if not dmarc:
        out.append("DMARC: missing")
    else:
        pol = (re.search(r"\bp=(\w+)", dmarc) or [None, "?"])[1]
        out.append(f"DMARC: policy={pol}" + (" (monitoring only)" if pol == "none" else "")
                   + ("" if "rua=" in dmarc else " - no rua reporting address"))
    out.append("DKIM: key published" if txt(f"{selector}._domainkey.{domain}") else "DKIM: selector not found")
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="parse a raw header file"); a.add_argument("file")
    a.add_argument("--json", action="store_true")
    k = sub.add_parser("keygen"); k.add_argument("domain"); k.add_argument("--selector", default="s1")
    k.add_argument("--out", default="keys")
    s = sub.add_parser("sign"); s.add_argument("file"); s.add_argument("domain")
    s.add_argument("--selector", default="s1"); s.add_argument("--key", required=True)
    v = sub.add_parser("verify"); v.add_argument("file")
    z = sub.add_parser("zone"); z.add_argument("domain"); z.add_argument("--ip", nargs="+", required=True)
    z.add_argument("--selector", default="s1"); z.add_argument("--dkim-txt", required=True)
    z.add_argument("--phase", choices=["monitor", "quarantine", "reject"], default="monitor")
    z.add_argument("--rua", default=None)
    c = sub.add_parser("check", help="lint live DNS"); c.add_argument("domain")
    c.add_argument("--selector", default="s1")
    args = ap.parse_args()

    if args.cmd == "analyze":
        r = analyze(Path(args.file).read_text())
        if args.json:
            print(json.dumps(r, indent=2))
        else:
            print(f"{r['verdict']}  score={r['score']}/100  from={r['from_domain']}")
            print("  results:", r["results"], "| aligned:", r["aligned"])
            print("\n".join(f"  - {f}" for f in r["findings"]))
    elif args.cmd == "keygen":
        print(generate_keys(args.domain, args.selector, Path(args.out)))
    elif args.cmd == "sign":
        sys.stdout.buffer.write(sign_message(Path(args.file).read_bytes(), args.domain,
                                             args.selector, Path(args.key)))
    elif args.cmd == "verify":
        ok = verify_message(Path(args.file).read_bytes())
        print("DKIM:", "PASS" if ok else "FAIL"); sys.exit(0 if ok else 1)
    elif args.cmd == "zone":
        print(build_zone(args.domain, args.ip, args.selector, args.dkim_txt, args.phase,
                         args.rua or f"dmarc@{args.domain}"))
    elif args.cmd == "check":
        print("\n".join(lint_dns(args.domain, args.selector)))


if __name__ == "__main__":
    main()
