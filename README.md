certinfo
========

X.509 certificate information extraction functions.
Does support DER, PEM and bare Base64 input.
Returns a JSON-friendly object with validity dates, subject, issuer,
signature algorithm and subjectAltName values.
Fields that appear multiple times in subject or issuer are returned as arrays;
unknown attribute types use their dotted OID as the field name.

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
      "issuer": {
        "countryName": "US",
        "organizationName": "Let's Encrypt",
        "commonName": "YE1"
      },
      "validity": {
        "notBefore": "2026-11-23T21:09:47Z",
        "notAfter": "2027-02-21T21:09:46Z"
      },
      "subject": {
        "commonName": "asn1js.eu"
      },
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
