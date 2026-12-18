import test from 'node:test';
import assert from 'node:assert/strict';
import {
  parseSpf,
  parseDmarc,
  parseCaa,
  parseMtaSts,
  parseMx,
  parseSecurityTxt,
  parseWebHeaders,
  scoreOrganisation,
} from '../src/parsers.mjs';

test('parseSpf classifies strict, soft, duplicate, and missing records', () => {
  assert.equal(parseSpf(['v=spf1 include:_spf.google.com -all']).status, 'strict_fail');
  assert.equal(parseSpf(['v=spf1 include:spf.protection.outlook.com ~all']).status, 'soft_fail');
  assert.equal(parseSpf(['google-site-verification=abc']).status, 'missing');

  const dup = parseSpf(['v=spf1 -all', 'v=spf1 ~all']);
  assert.equal(dup.duplicate, true);
});

test('parseDmarc classifies reject, quarantine, none, pct, and missing', () => {
  const r = parseDmarc(['v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc@example.nz']);
  assert.equal(r.status, 'reject');
  assert.equal(r.hasRua, true);
  assert.equal(r.pct, 100);

  const q = parseDmarc(['v=DMARC1; p=quarantine; pct=50']);
  assert.equal(q.status, 'quarantine');
  assert.equal(q.pct, 50);

  const n = parseDmarc(['v=DMARC1; p=none; rua=mailto:test@example.nz']);
  assert.equal(n.status, 'none');

  assert.equal(parseDmarc([]).status, 'missing');
});

test('parseMtaSts and parseMx detect email transport and gateway concentration', () => {
  assert.equal(parseMtaSts(['v=STSv1; id=20261201']).status, 'present');
  assert.equal(parseMtaSts(['v=STSv1; id=20261201']).id, '20261201');
  assert.equal(parseMtaSts([]).status, 'missing');

  assert.equal(parseMx([{ priority: 10, exchange: 'example-co-nz.mail.protection.outlook.com' }]).provider, 'Microsoft 365');
  assert.equal(parseMx([{ priority: 10, exchange: 'au-smtp-inbound-1.mimecast.com' }]).provider, 'Mimecast');
  assert.equal(parseMx([{ priority: 10, exchange: 'mxa-00123401.gslb.pphosted.com' }]).provider, 'Proofpoint');
  assert.equal(parseMx([{ priority: 1, exchange: 'aspmx.l.google.com' }]).provider, 'Google Workspace');
  assert.equal(parseMx([]).provider, 'None');
});

test('parseSecurityTxt parses RFC 9116 valid, PGP-signed, expired, malformed, soft-404 HTML, and Imperva/CF WAF blocks', () => {
  const now = new Date('2026-12-18T00:00:00Z');

  const valid = parseSecurityTxt({
    status: 200,
    headers: { 'content-type': 'text/plain; charset=utf-8' },
    url: 'https://example.nz/.well-known/security.txt',
    body: [
      '-----BEGIN PGP SIGNED MESSAGE-----',
      'Hash: SHA256',
      '',
      '# Security policy',
      'Contact: mailto:security@example.nz',
      'Policy: https://example.nz/vdp',
      'Expires: 2027-06-01T00:00:00Z',
      '-----BEGIN PGP SIGNATURE-----',
      'iQIzBAEBCAAdFiEE...',
      '-----END PGP SIGNATURE-----',
    ].join('\n'),
  }, now);
  assert.equal(valid.status, 'valid');
  assert.deepEqual(valid.contacts, ['mailto:security@example.nz']);
  assert.equal(valid.policy, 'https://example.nz/vdp');
  assert.equal(valid.isExpired, false);

  const expired = parseSecurityTxt({
    status: 200,
    headers: { 'content-type': 'text/plain' },
    url: 'https://example.nz/.well-known/security.txt',
    body: 'Contact: mailto:sec@example.nz\nExpires: 2025-01-01T00:00:00Z\n',
  }, now);
  assert.equal(expired.status, 'expired');
  assert.equal(expired.isExpired, true);

  const malformed = parseSecurityTxt({
    status: 200,
    headers: { 'content-type': 'text/plain' },
    url: 'https://ncsc.govt.nz/.well-known/security.txt',
    body: 'Policy: https://www.ncsc.govt.nz/policy\n#Contact: mailto:disclosures@ncsc.govt.nz\n',
  }, now);
  assert.equal(malformed.status, 'malformed');
  assert.equal(malformed.reason, 'missing_required_contact_field');

  const soft404 = parseSecurityTxt({
    status: 200,
    headers: { 'content-type': 'text/html' },
    url: 'https://example.nz/.well-known/security.txt',
    body: '<!DOCTYPE html><html><head><title>Not found</title></head><body>Contact: fake</body></html>',
  }, now);
  assert.equal(soft404.status, 'missing');
  assert.equal(soft404.reason, 'html_soft_404');

  const imperva200 = parseSecurityTxt({
    status: 200,
    headers: { 'content-type': 'text/html' },
    url: 'https://example.govt.nz/.well-known/security.txt',
    body: '<html><head><META NAME="robots" CONTENT="noindex,nofollow"><script src="/_Incapsula_Resource?SWJIYLWA=abc"></script></head></html>',
  }, now);
  assert.equal(imperva200.status, 'waf_blocked');
});

test('parseWebHeaders handles healthy headers and WAF blocks without false negatives', () => {
  const ok = parseWebHeaders({
    status: 200,
    finalUrl: 'https://example.nz/',
    headers: {
      'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
      'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'strict-origin-when-cross-origin',
    },
    bodySnippet: '<html>ok</html>',
  });
  assert.equal(ok.status, 'ok');
  assert.equal(ok.hsts.strong, true);
  assert.equal(ok.frameProtection, true);

  const blocked = parseWebHeaders({
    status: 403,
    finalUrl: 'https://example.nz/',
    headers: { server: 'AkamaiGHost' },
    bodySnippet: 'Access Denied',
  });
  assert.equal(blocked.status, 'waf_blocked');
});

test('scoreOrganisation scores full observations out of 100 and excludes WAF-blocked layers fairly', () => {
  const full = scoreOrganisation({
    spf: { status: 'strict_fail', duplicate: false },
    dmarc: { status: 'reject', pct: 100 },
    caa: { status: 'present' },
    mtaSts: { status: 'present' },
    securityTxt: { status: 'valid' },
    web: {
      status: 'ok',
      https: true,
      hsts: { present: true, maxAge: 31536000, strong: true },
      csp: true,
      xContentTypeOptions: true,
      frameProtection: true,
      referrerPolicy: true,
    },
  });
  assert.equal(full.fullScore, 100);
  assert.equal(full.normalizedScore, 100);
  assert.equal(full.partialObservation, false);
  assert.equal(full.grade, 'A');

  const wafPartial = scoreOrganisation({
    spf: { status: 'strict_fail', duplicate: false },
    dmarc: { status: 'reject', pct: 100 },
    caa: { status: 'present' },
    mtaSts: { status: 'present' },
    securityTxt: { status: 'waf_blocked' },
    web: { status: 'waf_blocked' },
  });
  assert.equal(wafPartial.partialObservation, true);
  assert.equal(wafPartial.fullScore, null);
  assert.equal(wafPartial.dnsScore, 45);
  assert.equal(wafPartial.observableMax, 45);
  assert.equal(wafPartial.normalizedScore, 100);
});
