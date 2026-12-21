certinfo
========

X.509 certificate information extraction functions.
Does support DER, PEM and bare Base64 input.
Returns a JSON-friendly object with validity dates, subject, issuer,
signature algorithm and subjectAltName values.
Subject and issuer are ordered arrays of fields, each with `oid`, `name`
(when known) and `value`; unknown attribute types have no `name` and are
identified by their dotted OID. `subjectName` and `issuerName` contain the
complete distinguished names in the same format used by OpenSSL, with ` + `
separating values inside a multi-valued RDN.

NodeJS usage
------------

Install with `npm install --save @lapo/certinfo`, use like this:

    const
        fs = require('fs'),
        CertInfo = require('@lapo/certinfo'),
        certificate = fs.readFileSync(process.argv[2]),
        info = CertInfo.parse(certificate);
    console.log(JSON.stringify(info, null, 2));

Output example:

    {
      "version": 3,
      "serialNumber": "541337076332940769915127544552437369455364",
      "signature": {
        "oid": "1.2.840.10045.4.3.3",
        "name": "ecdsaWithSHA384"
      },
      "issuer": [
        {
          "oid": "2.5.4.6",
          "name": "countryName",
          "value": "US"
        },
        {
          "oid": "2.5.4.10",
          "name": "organizationName",
          "value": "Let's Encrypt"
        },
        {
          "oid": "2.5.4.3",
          "name": "commonName",
          "value": "YE1"
        }
      ],
      "issuerName": "C=US, O=Let's Encrypt, CN=YE1",
      "validity": {
        "notBefore": "2026-11-23T21:09:47Z",
        "notAfter": "2027-02-21T21:09:46Z"
      },
      "subject": [
        {
          "oid": "2.5.4.3",
          "name": "commonName",
          "value": "asn1js.eu"
        }
      ],
      "subjectName": "CN=asn1js.eu",
      "subjectAltName": [
        "asn1js.eu",
        "www.asn1js.eu"
      ]
    }

ISC license
-----------

X.509 information extraction Copyright (c) 2026 Lapo Luchini <lapo@lapo.it>

Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
