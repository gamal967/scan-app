'use strict';

const dns = require('node:dns').promises;
const { execFile } = require('node:child_process');
const fsSync = require('node:fs');
const fs = require('node:fs/promises');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { promisify } = require('node:util');

const Scan = require('../models/Scan');
const ScanJob = require('../models/ScanJob');
const { refreshScanJob } = require('../modules/scanJob');

const execFileAsync = promisify(execFile);
const MAX_OUTPUT_BYTES = 50 * 1024 * 1024;
const MAX_URL_LENGTH = 2048;
const MAX_DNS_ADDRESSES = 16;
const DEFAULT_TIMEOUT_MS = 30 * 60 * 1000;

const blockedIpv4Addresses = new net.BlockList();
[
    ['0.0.0.0', 8],
    ['10.0.0.0', 8],
    ['100.64.0.0', 10],
    ['127.0.0.0', 8],
    ['169.254.0.0', 16],
    ['172.16.0.0', 12],
    ['192.0.0.0', 24],
    ['192.0.2.0', 24],
    ['192.88.99.0', 24],
    ['192.168.0.0', 16],
    ['198.18.0.0', 15],
    ['198.51.100.0', 24],
    ['203.0.113.0', 24],
    ['224.0.0.0', 4],
    ['240.0.0.0', 4],
].forEach(([address, prefix]) => blockedIpv4Addresses.addSubnet(address, prefix, 'ipv4'));

const ipv6GlobalUnicast = new net.BlockList();
ipv6GlobalUnicast.addSubnet('2000::', 3, 'ipv6');
const blockedIpv6Addresses = new net.BlockList();
[
    ['2001::', 23], // protocol assignments, benchmarking, Teredo, and related special ranges
    ['2001:db8::', 32],
    ['2002::', 16], // deprecated 6to4 can embed an arbitrary IPv4 destination
].forEach(([address, prefix]) => blockedIpv6Addresses.addSubnet(address, prefix, 'ipv6'));

const blockedHostnames = new Set([
    'metadata',
    'metadata.google.internal',
    'metadata.google',
    'metadata.azure.internal',
    'instance-data',
]);
const blockedHostnameSuffixes = [
    '.localhost',
    '.local',
    '.internal',
    '.localdomain',
    '.home',
    '.home.arpa',
    '.test',
    '.invalid',
    '.example',
    '.onion',
];

function isPublicAddress(address, family) {
    if (family === 4) return !blockedIpv4Addresses.check(address, 'ipv4');
    if (family !== 6) return false;

    return ipv6GlobalUnicast.check(address, 'ipv6')
        && !blockedIpv6Addresses.check(address, 'ipv6');
}

function parseTarget(value) {
    if (typeof value !== 'string' || value.length > MAX_URL_LENGTH) {
        throw new Error('Enter a valid HTTPS URL');
    }

    let target;
    try {
        target = new URL(value);
    } catch {
        throw new Error('Enter a valid HTTPS URL');
    }

    if (
        target.protocol !== 'https:'
        || target.username
        || target.password
        || (target.port && target.port !== '443')
        || (target.pathname !== '/' && target.pathname !== '')
        || target.search
        || target.hash
    ) {
        throw new Error('Only an HTTPS domain on port 443 is allowed');
    }

    const hostname = target.hostname.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase();
    if (!hostname || blockedHostnames.has(hostname) || blockedHostnameSuffixes.some((suffix) => hostname.endsWith(suffix))) {
        throw new Error('Local and reserved hostnames cannot be scanned');
    }

    const family = net.isIP(hostname);
    if (!family && (!hostname.includes('.') || hostname.length > 253)) {
        throw new Error('Enter a fully qualified public domain name');
    }

    if (!family && hostname.split('.').some((label) => (
        !label || label.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    ))) {
        throw new Error('Enter a valid domain name');
    }

    return { hostname, target: `https://${target.host}/` };
}

async function resolvePublicTarget(value) {
    const parsed = parseTarget(value);
    const family = net.isIP(parsed.hostname);
    let addresses;

    if (family) {
        addresses = [{ address: parsed.hostname, family }];
    } else {
        addresses = await dns.lookup(parsed.hostname, { all: true, verbatim: true });
    }

    if (
        addresses.length === 0
        || addresses.length > MAX_DNS_ADDRESSES
        || addresses.some(({ address, family: addressFamily }) => !isPublicAddress(address, addressFamily))
    ) {
        throw new Error('The domain must resolve only to public IP addresses');
    }

    return { ...parsed, address: addresses[0].address, family: addresses[0].family };
}

function getTimeoutMs() {
    const configuredTimeout = Number(process.env.URL_SCAN_TIMEOUT_MS);
    return Number.isFinite(configuredTimeout) && configuredTimeout > 0
        ? configuredTimeout
        : DEFAULT_TIMEOUT_MS;
}

function getTestsslEnvironment() {
    const scanEnv = { ...process.env };
    [
        'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY',
        'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    ].forEach((key) => delete scanEnv[key]);
    return scanEnv;
}

function getTestsslBinary() {
    if (process.env.TESTSSL_BIN) return process.env.TESTSSL_BIN;

    // Support the common local clone path while keeping the Docker PATH fallback.
    const localBinary = path.join(os.homedir(), 'testssl.sh', 'testssl.sh');
    try {
        fsSync.accessSync(localBinary, fsSync.constants.X_OK);
        return localBinary;
    } catch {
        return 'testssl';
    }
}

async function executeUrlScan(scanId, url) {
    let scan;
    let outputDirectory;

    try {
        scan = await Scan.findById(scanId).select('jobId');
        if (!scan) return;

        console.info(`[url-scan] started scan=${scanId} job=${scan.jobId}`);
        await Scan.findByIdAndUpdate(scanId, { status: 'running' }, { runValidators: true });
        await refreshScanJob(scan.jobId);

        // Resolve again immediately before launch, then pin testssl to this exact IP.
        // --ip prevents a second DNS answer from redirecting the connection (DNS rebinding).
        const resolvedTarget = await resolvePublicTarget(url);
        outputDirectory = await fs.mkdtemp(path.join(os.tmpdir(), 'url-scan-'));
        const reportPath = path.join(outputDirectory, 'testssl.json');
        const pinnedAddress = resolvedTarget.family === 6
            ? `[${resolvedTarget.address}]`
            : resolvedTarget.address;
        const binary = getTestsslBinary();

        await execFileAsync(
            binary,
            [
                '--jsonfile', reportPath,
                '--ip', pinnedAddress,
                '--nodns', 'none',
                resolvedTarget.target,
            ],
            {
                timeout: getTimeoutMs(),
                maxBuffer: MAX_OUTPUT_BYTES,
                windowsHide: true,
                env: getTestsslEnvironment(),
            }
        );

        const results = JSON.parse(await fs.readFile(reportPath, 'utf8'));
        const scanSummary = {
            host: resolvedTarget.hostname,
            scannedIp: resolvedTarget.address,
            tool: 'testssl',
            completedAt: new Date(),
        };

        await Scan.findByIdAndUpdate(
            scanId,
            { status: 'completed', results, summary: scanSummary },
            { runValidators: true }
        );
        console.info(`[url-scan] completed scan=${scanId} ip=${resolvedTarget.address}`);
        await refreshScanJob(scan.jobId);
    } catch (error) {
        const details = error.stderr?.toString().trim() || error.message || 'URL scan failed';
        if (!scan) {
            console.error(`Failed to load URL scan ${scanId}:`, details);
            return;
        }

        console.error(`[url-scan] failed scan=${scanId} job=${scan.jobId}`, {
            message: error.message,
            code: error.code,
            signal: error.signal,
            killed: error.killed,
            stderr: error.stderr?.toString().trim().slice(0, 2000),
        });

        try {
            await Scan.findByIdAndUpdate(
                scanId,
                { status: 'failed', summary: { tool: 'testssl', error: details } },
                { runValidators: true }
            );
            await refreshScanJob(scan.jobId);
        } catch (updateError) {
            console.error(`Failed to save URL scan failure for ${scanId}:`, updateError.message);
        }
    } finally {
        if (outputDirectory) {
            await fs.rm(outputDirectory, { recursive: true, force: true }).catch((error) => {
                console.error(`Failed to remove URL scan output directory:`, error.message);
            });
        }
    }
}

exports.isPublicUrl = async (value) => {
    try {
        await resolvePublicTarget(value);
        return true;
    } catch {
        return false;
    }
};

exports.createUrlScan = async (url, jobId) => {
    // Validate before creating a job/scan; execution resolves and pins the address again.
    await resolvePublicTarget(url);

    let job;
    if (jobId) {
        job = await ScanJob.findById(jobId);
        if (!job) throw new Error(`ScanJob '${jobId}' not found`);
    } else {
        job = await ScanJob.create({ status: 'pending', totalScans: 1 });
    }

    return Scan.create({
        type: 'url',
        jobId: job._id,
        url,
        tool: 'testssl',
        status: 'pending',
    });
};

exports.startUrlScan = (scan) => executeUrlScan(scan._id, scan.url);
