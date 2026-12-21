#!/usr/bin/env node
'use strict';

const
    fs = require('fs'),
    CertInfo = require('./certinfo.js'),
    files = {
        'asn1js-eu.pem': {
            version: 3,
            serialNumber: '541337076332940769915127544552437369455364',
            signature: {
                oid: '1.2.840.10045.4.3.3',
                name: 'ecdsaWithSHA384',
            },
            issuer: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'US',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Let\'s Encrypt',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'YE1',
                },
            ],
            issuerName: 'C=US, O=Let\'s Encrypt, CN=YE1',
            validity: {
                notBefore: '2026-11-23T21:09:47Z',
                notAfter: '2027-02-21T21:09:46Z',
            },
            subject: [
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'asn1js.eu',
                },
            ],
            subjectName: 'CN=asn1js.eu',
            subjectAltName: [
                'asn1js.eu',
                'www.asn1js.eu',
            ],
        },
        'custom-oid.pem': {
            version: 3,
            serialNumber: '2',
            signature: {
                oid: '1.2.840.10045.4.3.2',
                name: 'ecdsaWithSHA256',
            },
            issuer: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'IT',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Example',
                },
                {
                    oid: '1.3.6.1.4.1.32473.1',
                    value: 'custom value',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'custom-oid.example',
                },
            ],
            issuerName: 'C=IT, O=Example, 1.3.6.1.4.1.32473.1=custom value, CN=custom-oid.example',
            validity: {
                notBefore: '2026-12-21T13:16:31Z',
                notAfter: '2036-12-18T13:16:31Z',
            },
            subject: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'IT',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Example',
                },
                {
                    oid: '1.3.6.1.4.1.32473.1',
                    value: 'custom value',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'custom-oid.example',
                },
            ],
            subjectName: 'C=IT, O=Example, 1.3.6.1.4.1.32473.1=custom value, CN=custom-oid.example',
            subjectAltName: [],
        },
        'duplicate-field.pem': {
            version: 3,
            serialNumber: '1',
            signature: {
                oid: '1.2.840.10045.4.3.2',
                name: 'ecdsaWithSHA256',
            },
            issuer: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'IT',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Lapo Luchini',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'One',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'Two',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'duplicate.example',
                },
            ],
            issuerName: 'C=IT, O=Lapo Luchini, OU=One, OU=Two, CN=duplicate.example',
            validity: {
                notBefore: '2026-12-21T13:11:54Z',
                notAfter: '2036-12-18T13:11:54Z',
            },
            subject: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'IT',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Lapo Luchini',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'One',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'Two',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'duplicate.example',
                },
            ],
            subjectName: 'C=IT, O=Lapo Luchini, OU=One, OU=Two, CN=duplicate.example',
            subjectAltName: [],
        },
        'google-we2.pem': {
            version: 3,
            serialNumber: '170058220837755766831192027518741805976',
            signature: {
                oid: '1.2.840.113549.1.1.11',
                name: 'sha256WithRSAEncryption',
            },
            issuer: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'US',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Google Trust Services LLC',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'GTS Root R1',
                },
            ],
            issuerName: 'C=US, O=Google Trust Services LLC, CN=GTS Root R1',
            validity: {
                notBefore: '2023-12-13T09:00:00Z',
                notAfter: '2029-02-20T14:00:00Z',
            },
            subject: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'US',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Google Trust Services',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'WR2',
                },
            ],
            subjectName: 'C=US, O=Google Trust Services, CN=WR2',
            subjectAltName: [],
        },
        'letsencrypt-ye1.pem': {
            version: 3,
            serialNumber: '124767990368497485228327191697811835646',
            signature: {
                oid: '1.2.840.10045.4.3.3',
                name: 'ecdsaWithSHA384',
            },
            issuer: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'US',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'ISRG',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'Root YE',
                },
            ],
            issuerName: 'C=US, O=ISRG, CN=Root YE',
            validity: {
                notBefore: '2025-09-03T00:00:00Z',
                notAfter: '2028-09-02T23:59:59Z',
            },
            subject: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'US',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Let\'s Encrypt',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'YE1',
                },
            ],
            subjectName: 'C=US, O=Let\'s Encrypt, CN=YE1',
            subjectAltName: [],
        },
        'multi-valued-rdn.pem': {
            version: 3,
            serialNumber: '3',
            signature: {
                oid: '1.2.840.10045.4.3.2',
                name: 'ecdsaWithSHA256',
            },
            issuer: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'IT',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Example',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'One',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'Two',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'multi-valued.example',
                },
            ],
            issuerName: 'C=IT, O=Example, OU=One + OU=Two, CN=multi-valued.example',
            validity: {
                notBefore: '2026-12-21T13:34:27Z',
                notAfter: '2036-12-18T13:34:27Z',
            },
            subject: [
                {
                    oid: '2.5.4.6',
                    name: 'countryName',
                    value: 'IT',
                },
                {
                    oid: '2.5.4.10',
                    name: 'organizationName',
                    value: 'Example',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'One',
                },
                {
                    oid: '2.5.4.11',
                    name: 'organizationalUnitName',
                    value: 'Two',
                },
                {
                    oid: '2.5.4.3',
                    name: 'commonName',
                    value: 'multi-valued.example',
                },
            ],
            subjectName: 'C=IT, O=Example, OU=One + OU=Two, CN=multi-valued.example',
            subjectAltName: [],
        },
    },
    formats = {
        buffer: pem => Buffer.from(pem),
        ascii: pem => pem,
        base64: pem => pem.replace(/-----[^-]+-----/g, ''),
        der: pem => Buffer.from(pem.replace(/-----[^-]+-----/g, ''), 'base64'),
        binary: pem => Buffer.from(pem.replace(/-----[^-]+-----/g, ''), 'base64').toString('binary'),
    };

let
    run = 0,
    error = 0;
Object.keys(files).forEach(file => {
    const pem = fs.readFileSync('examples/' + file, { encoding: 'ascii' });
    Object.keys(formats).forEach(format => {
        let result;
        try {
            result = JSON.stringify(CertInfo.parse(formats[format](pem)));
        } catch (e) {
            result = 'Exception:\n' + e;
        }
        ++run;
        if (result == JSON.stringify(files[file]))
            console.log('\x1B[1m\x1B[32mOK \x1B[39m\x1B[22m ' + file + ' ' + format);
        else {
            ++error;
            console.log('\x1B[1m\x1B[31mERR\x1B[39m\x1B[22m ' + file + ' ' + format + '\n' + result);
        }
    });
});
console.log('Errors: ' + error + '/' + run + '.');
process.exit(error ? 1 : 0);
