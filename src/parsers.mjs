/**
 * Pure parsers and transparent scoring for strictly passive DNS
 * (SPF, DMARC, CAA, MTA-STS, MX provider), RFC 9116 security.txt,
 * and HTTP security header checks.
 */

export function parseSpf(txtRecords = []) {
  const flat = txtRecords
    .map((r) => (Array.isArray(r) ? r.join('') : String(r)).trim())
    .filter(Boolean);

  const spfRecords = flat.filter((r) => /^v=spf1(\s|$)/i.test(r));
  if (spfRecords.length === 0) {
    return { status: 'missing', mechanism: null, record: null, duplicate: false };
  }

  const record = spfRecords[0];
  const duplicate = spfRecords.length > 1;
  const lower = record.toLowerCase();

  let mechanism = 'none';
  let status = 'weak';
  if (/(^|\s)-all(\s|$)/.test(lower)) {
    mechanism = '-all';
    status = 'strict_fail';
  } else if (/(^|\s)~all(\s|$)/.test(lower)) {
    mechanism = '~all';
    status = 'soft_fail';
  } else if (/(^|\s)\?all(\s|$)/.test(lower)) {
    mechanism = '?all';
    status = 'weak';
  } else if (/(^|\s)\+?all(\s|$)/.test(lower)) {
    mechanism = '+all';
    status = 'open';
  } else if (/(^|\s)redirect=/.test(lower)) {
    mechanism = 'redirect';
    status = 'redirect';
  }

  return { status, mechanism, record, duplicate };
}

export function parseDmarc(txtRecords = []) {
  const flat = txtRecords
    .map((r) => (Array.isArray(r) ? r.join('') : String(r)).trim())
    .filter(Boolean);

  const dmarcRecords = flat.filter((r) => /^v=DMARC1(\s*;|$)/i.test(r));
  if (dmarcRecords.length === 0) {
    return {
      status: 'missing',
      policy: null,
      subdomainPolicy: null,
      pct: null,
      hasRua: false,
      record: null,
      duplicate: false,
    };
  }

  const record = dmarcRecords[0];
  const duplicate = dmarcRecords.length > 1;
  const tags = {};
  for (const part of record.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim().toLowerCase();
    const val = part.slice(idx + 1).trim();
    if (key) tags[key] = val;
  }

  const policy = (tags.p || '').toLowerCase();
  const subdomainPolicy = tags.sp ? tags.sp.toLowerCase() : null;
  const pct = tags.pct !== undefined && tags.pct !== '' ? Number(tags.pct) : 100;
  const validPct = Number.isFinite(pct) && pct >= 0 && pct <= 100 ? pct : 100;

  let status = 'invalid';
  if (policy === 'reject') status = 'reject';
  else if (policy === 'quarantine') status = 'quarantine';
  else if (policy === 'none') status = 'none';

  return {
    status,
    policy: policy || null,
    subdomainPolicy,
    pct: validPct,
    hasRua: Boolean(tags.rua),
    record,
    duplicate,
  };
}

export function parseCaa(caaRecords = []) {
  if (!Array.isArray(caaRecords) || caaRecords.length === 0) {
    return { status: 'missing', issuers: [], count: 0 };
  }
  const issuers = [];
  for (const rec of caaRecords) {
    const val = rec?.issue || rec?.issuewild || rec?.value || '';
    if (val && !issuers.includes(val)) issuers.push(val);
  }
  return {
    status: 'present',
    issuers,
    count: caaRecords.length,
  };
}

export function parseMtaSts(txtRecords = []) {
  const flat = txtRecords
    .map((r) => (Array.isArray(r) ? r.join('') : String(r)).trim())
    .filter(Boolean);

  const rec = flat.find((r) => /^v=STSv1(\s*;|$)/i.test(r));
  if (!rec) {
    return { status: 'missing', id: null, record: null };
  }
  const idMatch = rec.match(/id\s*=\s*([^;\s]+)/i);
  return {
    status: 'present',
    id: idMatch ? idMatch[1] : null,
    record: rec,
  };
}

export function parseMx(mxRecords = []) {
  if (!Array.isArray(mxRecords) || mxRecords.length === 0) {
    return { provider: 'None', hosts: [] };
  }
  const sorted = [...mxRecords].sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
  const hosts = sorted.map((r) => String(r.exchange || r).toLowerCase().replace(/\.$/, '')).filter(Boolean);
  const joined = hosts.join(' ');

  let provider = 'Self-hosted / Other';
  if (joined.includes('pphosted.com') || joined.includes('proofpoint.com')) provider = 'Proofpoint';
  else if (joined.includes('mimecast.com')) provider = 'Mimecast';
  else if (joined.includes('protection.outlook.com') || joined.includes('mail.eo.outlook.com')) provider = 'Microsoft 365';
  else if (joined.includes('google.com') || joined.includes('googlemail.com') || joined.includes('aspmx.l.google.com')) provider = 'Google Workspace';
  else if (joined.includes('iphmx.com') || joined.includes('cisco.com')) provider = 'Cisco Secure Email';
  else if (joined.includes('barracudanetworks.com')) provider = 'Barracuda';
  else if (joined.includes('trendmicro.com') || joined.includes('tmes.')) provider = 'Trend Micro';
  else if (joined.includes('messagelabs.com') || joined.includes('symantec')) provider = 'Broadcom / Symantec';
  else if (joined.includes('mailcontrol.com') || joined.includes('forcepoint')) provider = 'Forcepoint';
  else if (joined.includes('mailguard.com.au')) provider = 'MailGuard';
  else if (joined.includes('smxemail.com')) provider = 'SMX (NZ)';
  else if (joined.includes('cloudflare.net')) provider = 'Cloudflare Email';
  else if (joined.includes('amazonses.com')) provider = 'Amazon SES';

  return { provider, hosts: hosts.slice(0, 4) };
}

export function looksLikeWafBlock(status, headers = {}, bodySnippet = '') {
  const h = normalizeHeaders(headers);
  const snippet = String(bodySnippet || '').toLowerCase();

  if (status === 429 || status === 406) return true;
  if (h['cf-mitigated'] === 'challenge') return true;

  const challengeBodyMarkers = [
    '/_incapsula_resource',
    '<title>request blocked</title>',
    '<meta name="ak-status-code"',
    '<title>unable to process request</title>',
    '<title>just a moment...</title>',
    'checking your browser before accessing',
    'attention required! | cloudflare',
    'pardon our interruption',
    'access denied - sucuri',
    'bot protection',
  ];
  if (challengeBodyMarkers.some((m) => snippet.includes(m))) {
    return true;
  }

  if (status === 403 || status === 503) {
    const wafHeaderHints = [
      h['cf-ray'] && (snippet.includes('cloudflare') || snippet.includes('just a moment') || snippet.includes('attention required')),
      (h['server'] || '').toLowerCase().includes('akamai') || (h['server'] || '').toLowerCase().includes('cloudfront') || (h['server'] || '').toLowerCase().includes('imperva'),
      Boolean(h['x-akamai-transformed']) || Boolean(h['akamai-grn']),
      Boolean(h['x-iinfo']) || Boolean(h['x-cdn'] && h['x-cdn'].toLowerCase().includes('imperva')),
      snippet.includes('access denied') || snippet.includes('request blocked') || snippet.includes('enable javascript') || snippet.includes('incapsula') || snippet.includes('just a moment') || snippet.includes('checking your browser'),
      status === 403 && !snippet.includes('contact:'),
    ];
    if (wafHeaderHints.some(Boolean)) return true;
  }

  return false;
}

export function normalizeHeaders(headers = {}) {
  const out = {};
  if (!headers) return out;
  if (typeof headers.forEach === 'function') {
    headers.forEach((v, k) => {
      out[String(k).toLowerCase()] = String(v);
    });
    return out;
  }
  for (const [k, v] of Object.entries(headers)) {
    out[String(k).toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v ?? '');
  }
  return out;
}

export function parseSecurityTxt({ status, headers = {}, body = '', url = null }, nowDate = new Date()) {
  const h = normalizeHeaders(headers);
  const contentType = (h['content-type'] || '').toLowerCase();

  if (status === null || status === undefined) {
    return { status: 'unreachable', url, contacts: [], policy: null, expires: null, isExpired: false };
  }

  if (looksLikeWafBlock(status, h, body)) {
    return { status: 'waf_blocked', httpStatus: status, url, contacts: [], policy: null, expires: null, isExpired: false };
  }

  if (status !== 200) {
    return { status: 'missing', httpStatus: status, url, contacts: [], policy: null, expires: null, isExpired: false };
  }

  const trimmed = String(body || '').trim();
  if (
    !trimmed ||
    contentType.includes('text/html') ||
    /^<!doctype\s+html/i.test(trimmed) ||
    /^<html[\s>]/i.test(trimmed) ||
    /<head[\s>]/i.test(trimmed.slice(0, 400))
  ) {
    return { status: 'missing', httpStatus: status, url, reason: 'html_soft_404', contacts: [], policy: null, expires: null, isExpired: false };
  }

  const lines = trimmed.split(/\r?\n/);
  const fields = {
    contact: [],
    expires: null,
    policy: [],
    encryption: [],
    canonical: [],
    acknowledgments: [],
    hiring: [],
    preferredLanguages: null,
  };

  let inPgpSig = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line.startsWith('-----BEGIN PGP SIGNATURE-----')) {
      inPgpSig = true;
      continue;
    }
    if (inPgpSig) continue;
    if (line.startsWith('-----BEGIN PGP SIGNED MESSAGE-----') || /^Hash:\s/i.test(line)) {
      continue;
    }

    const colon = line.indexOf(':');
    if (colon === -1) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (!val) continue;

    if (key === 'contact') fields.contact.push(val);
    else if (key === 'expires' && !fields.expires) fields.expires = val;
    else if (key === 'policy') fields.policy.push(val);
    else if (key === 'encryption') fields.encryption.push(val);
    else if (key === 'canonical') fields.canonical.push(val);
    else if (key === 'acknowledgments' || key === 'acknowledgements') fields.acknowledgments.push(val);
    else if (key === 'hiring') fields.hiring.push(val);
    else if (key === 'preferred-languages') fields.preferredLanguages = val;
  }

  if (fields.contact.length === 0) {
    const hasOtherRfcFields =
      fields.policy.length > 0 ||
      fields.encryption.length > 0 ||
      fields.canonical.length > 0 ||
      fields.acknowledgments.length > 0 ||
      fields.hiring.length > 0 ||
      Boolean(fields.expires);
    if (hasOtherRfcFields) {
      return {
        status: 'malformed',
        httpStatus: status,
        url,
        reason: 'missing_required_contact_field',
        contacts: [],
        policy: fields.policy[0] || null,
        encryption: fields.encryption[0] || null,
        canonical: fields.canonical[0] || null,
        acknowledgments: fields.acknowledgments[0] || null,
        expires: fields.expires,
        isExpired: false,
      };
    }
    return { status: 'missing', httpStatus: status, url, reason: 'no_contact_field', contacts: [], policy: null, expires: null, isExpired: false };
  }

  let isExpired = false;
  let expiresValidDate = false;
  if (fields.expires) {
    const parsed = Date.parse(fields.expires);
    if (!Number.isNaN(parsed)) {
      expiresValidDate = true;
      isExpired = parsed < nowDate.getTime();
    }
  }

  let parsedStatus = 'valid';
  if (isExpired) parsedStatus = 'expired';
  else if (!expiresValidDate) parsedStatus = 'valid_no_expiry';

  return {
    status: parsedStatus,
    httpStatus: status,
    url,
    contacts: fields.contact,
    policy: fields.policy[0] || null,
    encryption: fields.encryption[0] || null,
    canonical: fields.canonical[0] || null,
    acknowledgments: fields.acknowledgments[0] || null,
    expires: fields.expires,
    isExpired,
  };
}

export function parseWebHeaders({ status, headers = {}, finalUrl = null, bodySnippet = '', error = null }) {
  if (error || status === null || status === undefined) {
    return {
      status: 'unreachable',
      error: error || 'request_failed',
      finalUrl,
      https: false,
      hsts: { present: false, maxAge: 0, strong: false, includeSubDomains: false, preload: false },
      csp: false,
      xContentTypeOptions: false,
      frameProtection: false,
      referrerPolicy: false,
    };
  }

  const h = normalizeHeaders(headers);
  if (looksLikeWafBlock(status, h, bodySnippet)) {
    return {
      status: 'waf_blocked',
      httpStatus: status,
      finalUrl,
      https: Boolean(finalUrl && finalUrl.startsWith('https://')),
      hsts: parseHstsHeader(h['strict-transport-security']),
      csp: Boolean(h['content-security-policy']),
      xContentTypeOptions: (h['x-content-type-options'] || '').toLowerCase().includes('nosniff'),
      frameProtection: hasFrameProtection(h),
      referrerPolicy: Boolean(h['referrer-policy']),
    };
  }

  const https = Boolean(finalUrl && finalUrl.startsWith('https://'));
  const hsts = parseHstsHeader(h['strict-transport-security']);

  return {
    status: 'ok',
    httpStatus: status,
    finalUrl,
    https,
    hsts,
    csp: Boolean(h['content-security-policy']),
    xContentTypeOptions: (h['x-content-type-options'] || '').toLowerCase().includes('nosniff'),
    frameProtection: hasFrameProtection(h),
    referrerPolicy: Boolean(h['referrer-policy']),
  };
}

export function parseHstsHeader(raw) {
  if (!raw) return { present: false, maxAge: 0, strong: false, includeSubDomains: false, preload: false };
  const match = String(raw).match(/max-age\s*=\s*(\d+)/i);
  const maxAge = match ? Number(match[1]) : 0;
  return {
    present: true,
    maxAge,
    strong: maxAge >= 15768000,
    includeSubDomains: /includesubdomains/i.test(raw),
    preload: /preload/i.test(raw),
  };
}

function hasFrameProtection(h) {
  const xfo = (h['x-frame-options'] || '').toLowerCase();
  if (xfo.includes('deny') || xfo.includes('sameorigin')) return true;
  const csp = (h['content-security-policy'] || '').toLowerCase();
  if (csp.includes('frame-ancestors')) return true;
  return false;
}

export function scoreOrganisation({ spf, dmarc, caa, mtaSts = { status: 'missing' }, securityTxt, web }) {
  // 1. DNS & Email Authentication (45 points, always authoritative)
  // DMARC 23 + SPF 11 + CAA 7 + MTA-STS 4 = 45
  let dmarcPts = 0;
  if (dmarc.status === 'reject') dmarcPts = dmarc.pct < 100 ? 19 : 23;
  else if (dmarc.status === 'quarantine') dmarcPts = dmarc.pct < 100 ? 13 : 17;
  else if (dmarc.status === 'none') dmarcPts = 7;

  let spfPts = 0;
  if (spf.status === 'strict_fail') spfPts = 11;
  else if (spf.status === 'soft_fail') spfPts = 9;
  else if (spf.status === 'redirect') spfPts = 8;
  else if (spf.status === 'weak') spfPts = 4;
  if (spf.duplicate) spfPts = Math.min(spfPts, 4);

  const caaPts = caa.status === 'present' ? 7 : 0;
  const mtaStsPts = mtaSts?.status === 'present' ? 4 : 0;
  const dnsScore = dmarcPts + spfPts + caaPts + mtaStsPts; // / 45

  // 2. Responsible Disclosure (25 points, excluded from denominator if WAF-blocked/unreachable)
  const disclosureObservable = securityTxt.status !== 'waf_blocked' && securityTxt.status !== 'unreachable';
  let disclosureScore = null;
  if (disclosureObservable) {
    if (securityTxt.status === 'valid') disclosureScore = 25;
    else if (securityTxt.status === 'valid_no_expiry') disclosureScore = 20;
    else if (securityTxt.status === 'expired') disclosureScore = 12;
    else if (securityTxt.status === 'malformed') disclosureScore = 10;
    else disclosureScore = 0;
  }

  // 3. Web Transport & Headers (30 points, excluded from denominator if WAF-blocked/unreachable)
  const webObservable = web.status === 'ok';
  let webScore = null;
  if (webObservable) {
    webScore = 0;
    if (web.https) webScore += 10;
    if (web.hsts.strong) webScore += 8;
    else if (web.hsts.present && web.hsts.maxAge > 0) webScore += 4;
    if (web.csp) webScore += 5;
    if (web.xContentTypeOptions) webScore += 3;
    if (web.frameProtection) webScore += 2;
    if (web.referrerPolicy) webScore += 2;
  }

  let observablePoints = dnsScore;
  let observableMax = 45;
  if (disclosureObservable) {
    observablePoints += disclosureScore;
    observableMax += 25;
  }
  if (webObservable) {
    observablePoints += webScore;
    observableMax += 30;
  }

  const partialObservation = !(disclosureObservable && webObservable);
  const normalizedScore = Math.round((observablePoints / observableMax) * 100);
  const fullScore = partialObservation ? null : observablePoints;

  return {
    dnsScore,
    dnsMax: 45,
    disclosureScore,
    disclosureMax: 25,
    webScore,
    webMax: 30,
    observablePoints,
    observableMax,
    fullScore,
    normalizedScore,
    partialObservation,
    grade: scoreToGrade(normalizedScore),
  };
}

export function scoreToGrade(score) {
  if (score >= 85) return 'A';
  if (score >= 70) return 'B';
  if (score >= 55) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}
