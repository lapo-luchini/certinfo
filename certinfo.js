// X.509 certificate information extraction
// Copyright (c) 2026 Lapo Luchini <lapo@lapo.it>

// Permission to use, copy, modify, and/or distribute this software for any
// purpose with or without fee is hereby granted, provided that the above
// copyright notice and this permission notice appear in all copies.
//
// THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
// WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
// MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
// ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
// WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
// ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
// OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

const { ASN1 } = require('@lapo/asn1js');

const shortNames = {
    '2.5.4.3': 'CN',
    '2.5.4.4': 'SN',
    '2.5.4.5': 'serialNumber',
    '2.5.4.6': 'C',
    '2.5.4.7': 'L',
    '2.5.4.8': 'ST',
    '2.5.4.9': 'street',
    '2.5.4.10': 'O',
    '2.5.4.11': 'OU',
    '2.5.4.12': 'title',
    '2.5.4.13': 'description',
    '2.5.4.14': 'searchGuide',
    '2.5.4.15': 'businessCategory',
    '2.5.4.16': 'postalAddress',
    '2.5.4.17': 'postalCode',
    '2.5.4.18': 'postOfficeBox',
    '2.5.4.19': 'physicalDeliveryOfficeName',
    '2.5.4.20': 'telephoneNumber',
    '2.5.4.21': 'telexNumber',
    '2.5.4.22': 'teletexTerminalIdentifier',
    '2.5.4.23': 'facsimileTelephoneNumber',
    '2.5.4.24': 'x121Address',
    '2.5.4.25': 'internationaliSDNNumber',
    '2.5.4.26': 'registeredAddress',
    '2.5.4.27': 'destinationIndicator',
    '2.5.4.28': 'preferredDeliveryMethod',
    '2.5.4.29': 'presentationAddress',
    '2.5.4.30': 'supportedApplicationContext',
    '2.5.4.31': 'member',
    '2.5.4.32': 'owner',
    '2.5.4.33': 'roleOccupant',
    '2.5.4.34': 'seeAlso',
    '2.5.4.35': 'userPassword',
    '2.5.4.36': 'userCertificate',
    '2.5.4.37': 'cACertificate',
    '2.5.4.38': 'authorityRevocationList',
    '2.5.4.39': 'certificateRevocationList',
    '2.5.4.40': 'crossCertificatePair',
    '2.5.4.41': 'name',
    '2.5.4.42': 'GN',
    '2.5.4.43': 'initials',
    '2.5.4.44': 'generationQualifier',
    '2.5.4.45': 'x500UniqueIdentifier',
    '2.5.4.46': 'dnQualifier',
    '2.5.4.47': 'enhancedSearchGuide',
    '2.5.4.48': 'protocolInformation',
    '2.5.4.49': 'distinguishedName',
    '2.5.4.50': 'uniqueMember',
    '2.5.4.51': 'houseIdentifier',
    '2.5.4.52': 'supportedAlgorithms',
    '2.5.4.53': 'deltaRevocationList',
    '2.5.4.54': 'dmdName',
    '2.5.4.65': 'pseudonym',
    '2.5.4.72': 'role',
    '2.5.4.97': 'organizationIdentifier',
    '2.5.4.98': 'c3',
    '2.5.4.99': 'n3',
    '2.5.4.100': 'dnsName',
    '0.9.2342.19200300.100.1.1': 'UID',
    '0.9.2342.19200300.100.1.25': 'DC',
    '1.2.840.113549.1.9.1': 'emailAddress',
};

function expectType(asn1, type, prefix) {
    if (!asn1 || asn1.typeName() != type)
        throw new Error(prefix + ' is not a DER ' + type + '.');
}

function parseInput(data) {
    const first = (typeof data == 'string') ? data.charCodeAt(0) : data[0];
    if (first == 0x30) // ASN.1 DER SEQUENCE
        return data;
    let b64;
    if (typeof data == 'string')
        b64 = data;
    else if (Buffer.isBuffer(data))
        b64 = data.toString('ascii');
    else
        b64 = Buffer.from(data).toString('ascii');
    // if PEM delimiter is found, keep only content
    const header = '-----BEGIN CERTIFICATE-----';
    const idx = b64.indexOf(header);
    if (idx >= 0) {
        const idx1 = idx + header.length;
        const idx2 = b64.indexOf('-----END CERTIFICATE-----', idx1);
        b64 = b64.slice(idx1, idx2);
    }
    // try Base64 on result
    return Buffer.from(b64, 'base64');
}

function parseCert(data) {
    try {
        return ASN1.decode(parseInput(data));
    } catch (e) {
        throw new Error('Could not decode ASN.1 structure.');
    }
}

function bytesOf(asn1) {
    const start = asn1.posContent(),
        end = asn1.posEnd(),
        enc = asn1.stream.enc;
    if (typeof enc == 'string')
        return Buffer.from(enc.slice(start, end), 'binary');
    return Buffer.from(enc.slice(start, end));
}

function parseOID(asn1, prefix) {
    expectType(asn1, 'OBJECT_IDENTIFIER', prefix);
    const lines = asn1.content().split('\n');
    const result = { oid: lines[0] };
    if (lines[1] && !lines[1].startsWith('('))
        result.name = lines[1];
    return result;
}

function parseInteger(asn1, prefix) {
    expectType(asn1, 'INTEGER', prefix);
    const s = asn1.content(),
        idx = s.lastIndexOf('\n');
    return (idx >= 0) ? s.slice(idx + 1) : s;
}

function parseTime(asn1, prefix) {
    const type = asn1.typeName();
    if (type != 'UTCTime' && type != 'GeneralizedTime')
        throw new Error(prefix + ' is not a DER UTCTime or GeneralizedTime.');
    let s = asn1.content();
    const idx = s.indexOf(' UTC');
    if (idx >= 0)
        s = s.slice(0, idx) + s.slice(idx + 4);
    s = s.replace(' ', 'T');
    if (!/(?:Z|[+-]\d\d:\d\d)$/.test(s))
        s += 'Z';
    return s;
}

function escapeNameValue(value) {
    return value.replace(/([\\,+"<>#;=])/g, '\\$1')
        .replace(/^ /, '\\ ')
        .replace(/ $/, '\\ ');
}

function parseName(asn1, prefix) {
    expectType(asn1, 'SEQUENCE', prefix);
    const fields = [],
        complete = [];
    for (let i = 0; i < asn1.sub.length; ++i) {
        const rdn = asn1.sub[i],
            rdnPrefix = prefix + '[' + i + ']',
            rdnComplete = [];
        expectType(rdn, 'SET', rdnPrefix);
        for (let j = 0; j < rdn.sub.length; ++j) {
            const atv = rdn.sub[j],
                atvPrefix = rdnPrefix + '[' + j + ']';
            expectType(atv, 'SEQUENCE', atvPrefix);
            if (atv.sub.length != 2)
                throw new Error(atvPrefix + ' is not a DER SEQUENCE of length 2.');
            const oid = parseOID(atv.sub[0], atvPrefix + '.type'),
                value = atv.sub[1].content();
            if (value === null)
                throw new Error(atvPrefix + '.value has an unsupported type.');
            const field = { oid: oid.oid };
            if (oid.name)
                field.name = oid.name;
            field.value = value;
            fields.push(field);
            const short = shortNames[oid.oid] || oid.oid;
            rdnComplete.push(short + '=' + escapeNameValue(value));
        }
        complete.push(rdnComplete.join(' + '));
    }
    return {
        fields: fields,
        complete: complete.join(', '),
    };
}

function parseAlgorithm(asn1, prefix) {
    expectType(asn1, 'SEQUENCE', prefix);
    if (!asn1.sub || asn1.sub.length < 1)
        throw new Error(prefix + ' is missing algorithm OID.');
    const alg = parseOID(asn1.sub[0], prefix + '.algorithm'),
        result = { oid: alg.oid };
    if (alg.name)
        result.name = alg.name;
    return result;
}

function parseOctetContents(asn1, prefix) {
    expectType(asn1, 'OCTET_STRING', prefix);
    if (asn1.sub && asn1.sub.length == 1)
        return asn1.sub[0];
    try {
        return ASN1.decode(bytesOf(asn1));
    } catch (e) {
        throw new Error(prefix + ' contents could not be decoded.');
    }
}

function parseIP(buf) {
    if (buf.length == 4)
        return Array.from(buf).join('.');
    if (buf.length == 16) {
        const parts = [];
        for (let i = 0; i < 16; i += 2)
            parts.push(buf.readUInt16BE(i).toString(16));
        return parts.join(':');
    }
    return buf.toString('hex');
}

function parseGeneralName(asn1, prefix) {
    if (asn1.tag.tagClass == 2) {
        switch (asn1.tag.tagNumber) {
        case 1: // rfc822Name
        case 2: // dNSName
        case 6: // uniformResourceIdentifier
            return bytesOf(asn1).toString('utf8');
        case 7: // iPAddress
            return parseIP(bytesOf(asn1));
        case 4: // directoryName
            return parseName(asn1.sub && asn1.sub[0], prefix).complete;
        }
    }
    return asn1.content();
}

function parseSubjectAltName(asn1, prefix) {
    const seq = parseOctetContents(asn1, prefix);
    expectType(seq, 'SEQUENCE', prefix);
    return seq.sub.map((item, i) => parseGeneralName(item, prefix + '[' + i + ']'));
}

function parseExtensions(asn1) {
    // [3] EXPLICIT Extensions
    const seq = asn1.sub && asn1.sub[0];
    expectType(seq, 'SEQUENCE', 'Extensions');
    const result = { subjectAltName: [] };
    for (let i = 0; i < seq.sub.length; ++i) {
        const ext = seq.sub[i],
            extPrefix = 'Extensions[' + i + ']';
        expectType(ext, 'SEQUENCE', extPrefix);
        if (!ext.sub || ext.sub.length < 2)
            throw new Error(extPrefix + ' is not a DER SEQUENCE of at least length 2.');
        const oid = parseOID(ext.sub[0], extPrefix + '.extnID');
        let idx = 1;
        if (ext.sub[idx].typeName() == 'BOOLEAN') // critical
            ++idx;
        if (idx >= ext.sub.length)
            throw new Error(extPrefix + ' is missing extnValue.');
        if (oid.oid == '2.5.29.17')
            result.subjectAltName = parseSubjectAltName(ext.sub[idx], extPrefix + '.extnValue');
    }
    return result;
}

function CertInfo(data) {
    this.certificate = parseCert(data);
}

CertInfo.prototype.extract = function () {
    const cert = this.certificate;
    expectType(cert, 'SEQUENCE', 'Certificate');
    if (!cert.sub || cert.sub.length != 3)
        throw new Error('Certificate is not a DER SEQUENCE of length 3.');
    const tbs = cert.sub[0];
    expectType(tbs, 'SEQUENCE', 'TBSCertificate');
    if (!tbs.sub || tbs.sub.length < 6)
        throw new Error('TBSCertificate is too short.');
    let idx = 0;
    let version = 1;
    if (tbs.sub[idx].typeName() == '[0]') {
        const ver = tbs.sub[idx].sub && tbs.sub[idx].sub[0];
        expectType(ver, 'INTEGER', 'TBSCertificate.version');
        version = Number(parseInteger(ver, 'TBSCertificate.version')) + 1;
        ++idx;
    }
    const serialNumber = parseInteger(tbs.sub[idx++], 'TBSCertificate.serialNumber');
    const tbsSignature = parseAlgorithm(tbs.sub[idx++], 'TBSCertificate.signature');
    const issuer = parseName(tbs.sub[idx++], 'TBSCertificate.issuer');
    const validity = tbs.sub[idx++];
    expectType(validity, 'SEQUENCE', 'TBSCertificate.validity');
    if (!validity.sub || validity.sub.length != 2)
        throw new Error('TBSCertificate.validity is not a DER SEQUENCE of length 2.');
    const notBefore = parseTime(validity.sub[0], 'TBSCertificate.validity.notBefore'),
        notAfter = parseTime(validity.sub[1], 'TBSCertificate.validity.notAfter');
    const subject = parseName(tbs.sub[idx++], 'TBSCertificate.subject');
    expectType(tbs.sub[idx++], 'SEQUENCE', 'TBSCertificate.subjectPublicKeyInfo');
    let extensions = { subjectAltName: [] };
    for (; idx < tbs.sub.length; ++idx) {
        if (tbs.sub[idx].typeName() == '[3]') {
            extensions = parseExtensions(tbs.sub[idx]);
            break;
        }
    }
    const signature = parseAlgorithm(cert.sub[1], 'Certificate.signatureAlgorithm');
    if (signature.oid != tbsSignature.oid)
        throw new Error('Certificate signature algorithm mismatch.');
    expectType(cert.sub[2], 'BIT_STRING', 'Certificate.signatureValue');
    return {
        version: version,
        serialNumber: serialNumber,
        signature: signature,
        issuer: issuer.fields,
        issuerName: issuer.complete,
        validity: {
            notBefore: notBefore,
            notAfter: notAfter,
        },
        subject: subject.fields,
        subjectName: subject.complete,
        subjectAltName: extensions.subjectAltName,
    };
};

CertInfo.parse = function (data) {
    return new CertInfo(data).extract();
};

CertInfo.extract = CertInfo.parse;

module.exports = CertInfo;
