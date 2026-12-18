# Aotearoa Cyber Hygiene Observatory

A strictly passive, zero-dependency, reproducible public-telemetry observatory measuring baseline cyber hygiene, inbound mail concentration, and RFC 9116 responsible disclosure readiness across 120 New Zealand organisations (8 sectors).

## Legal & Ethical Scope

New Zealand's Crimes Act 1961 (Section 252) has no statutory safe harbour for unauthorized active security testing. This project performs **only strictly passive, public-record checks**:

- Public DNS queries (`TXT` for SPF, `_dmarc`, and `_mta-sts`; `CAA` for certificate issuer locks; `MX` for mail gateway mapping)
- Standard HTTPS `GET` of the public homepage (`/`) to read response headers (`Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`)
- Standard HTTPS `GET` of RFC 9116 `/.well-known/security.txt` (and legacy `/security.txt`)

No port scanning, fuzzing, credential probing, or non-standard paths are ever touched. Organisations behind bot-protection WAFs (Imperva, Akamai, Cloudflare) are explicitly marked `WAF blocked` and excluded from the affected score denominator so bot protection is never penalized.

## Usage

Requires Node.js 20+ (no external packages):

```bash
npm test                               # Run parser, WAF detection, and scoring unit tests
npm run scan                           # Run live passive scan -> data/latest-scan.json + data/history/
npm run build                          # Build standalone index.html (with CSV export)
npm run all                            # Test + scan + build end to end
npm run check -- yourdomain.co.nz      # Check any single NZ domain in ~2 seconds
```

## Deployment & Automation

- **Vercel (static):** `vercel.json` is preconfigured with strict security headers (HSTS preload, CSP, nosniff, DENY framing). Deploy with `vercel --prod`.
- **GitHub Actions daily archive:** `.github/workflows/daily-scan.yml` runs daily at 06:00 NZST / 07:00 NZDT, archives `data/history/YYYY-MM-DD.json` and `data/history/trend.json`, rebuilds `index.html`, and commits changes automatically.
- **Mac mini self-hosted cron:** Run `scripts/refresh-and-archive.sh` from cron or launchd and serve the directory as static files.
