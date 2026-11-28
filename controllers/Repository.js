'use strict';

const dns = require('node:dns').promises;
const { execFile } = require('node:child_process');
const net = require('node:net');
const { promisify } = require('node:util');

const Scan = require('../models/Scan');
const ScanJob = require('../models/ScanJob');
const { refreshScanJob } = require('../modules/scanJob');

const execFileAsync = promisify(execFile);
const MAX_OUTPUT_BYTES = 50 * 1024 * 1024;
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
const blockedIpv6Addresses = new net.BlockList();
[
    ['::', 128],
    ['::1', 128],
    ['::ffff:0:0', 96],
    ['64:ff9b::', 96],
    ['64:ff9b:1::', 48],
    ['100::', 64],
    ['2001::', 23],
    ['2001:db8::', 32],
    ['fc00::', 7],
    ['fe80::', 10],
    ['ff00::', 8],
].forEach(([address, prefix]) => blockedIpv6Addresses.addSubnet(address, prefix, 'ipv6'));

function isPublicAddress(address, family) {
    if (family === 4) return !blockedIpv4Addresses.check(address, 'ipv4');
    return !blockedIpv6Addresses.check(address, 'ipv6');
}

async function hasOnlyPublicAddresses(hostname) {
    const addresses = net.isIP(hostname)
        ? [{ address: hostname, family: net.isIP(hostname) }]
        : await dns.lookup(hostname, { all: true, verbatim: true });

    return addresses.length > 0 && addresses.every(({ address, family }) => isPublicAddress(address, family));
}

async function isPublicGitRemote(url) {
    let target = new URL(url);

    for (let redirects = 0; redirects <= 3; redirects += 1) {
        const hostname = target.hostname.replace(/^\[|\]$/g, '').toLowerCase();
        if (
            target.protocol !== 'https:' ||
            target.username ||
            target.password ||
            (target.port && target.port !== '443') ||
            !(await hasOnlyPublicAddresses(hostname))
        ) {
            return false;
        }

        const endpoint = new URL(target);
        endpoint.pathname = `${target.pathname.replace(/\/+$/, '')}/info/refs`;
        endpoint.searchParams.set('service', 'git-upload-pack');

        const response = await fetch(endpoint, {
            headers: { accept: 'application/x-git-upload-pack-advertisement' },
            redirect: 'manual',
            signal: AbortSignal.timeout(7000),
        });

        if ([301, 302, 303, 307, 308].includes(response.status)) {
            const location = response.headers.get('location');
            await response.body?.cancel();
            if (!location || redirects === 3) return false;
            target = new URL(location, target);
            continue;
        }

        const isPublicRepository = response.ok &&
            response.headers.get('content-type')?.toLowerCase().includes('git-upload-pack-advertisement');
        await response.body?.cancel();
        return Boolean(isPublicRepository);
    }

    return false;
}

exports.isPublicRepositoryUrl = async (value) => {
    if (typeof value !== 'string' || value.length > 2048) return false;

    let url;
    try {
        url = new URL(value);
    } catch {
        return false;
    }

    if (
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        (url.port && url.port !== '443') ||
        url.search ||
        url.hash ||
        url.pathname.split('/').filter(Boolean).length < 2
    ) {
        return false;
    }

    const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    if (
        !hostname ||
        hostname === 'localhost' ||
        hostname.endsWith('.localhost') ||
        hostname.endsWith('.local') ||
        hostname.endsWith('.internal') ||
        hostname.endsWith('.test') ||
        hostname.endsWith('.invalid') ||
        hostname.endsWith('.example')
    ) {
        return false;
    }

    try {
        return (await hasOnlyPublicAddresses(hostname)) && await isPublicGitRemote(url.toString());
    } catch {
        return false;
    }
};

function getTimeoutMs() {
    const configuredTimeout = Number(process.env.REPOSITORY_SCAN_TIMEOUT_MS);
    return Number.isFinite(configuredTimeout) && configuredTimeout > 0
        ? configuredTimeout
        : DEFAULT_TIMEOUT_MS;
}

function summarizeResults(results) {
    const summary = { vulnerabilities: 0, secrets: 0, misconfigurations: 0 };

    for (const result of results.Results || []) {
        summary.vulnerabilities += result.Vulnerabilities?.length || 0;
        summary.secrets += result.Secrets?.length || 0;
        summary.misconfigurations += result.Misconfigurations?.length || 0;
    }

    return summary;
}

async function executeRepositoryScan(scanId, repoUrl) {
    let scan;

    try {
        scan = await Scan.findById(scanId).select('jobId');
        if (!scan) return;

        console.info(`[repository-scan] started scan=${scanId} job=${scan.jobId}`);
        await Scan.findByIdAndUpdate(scanId, { status: 'running' }, { runValidators: true });
        await refreshScanJob(scan.jobId);

        if (!(await exports.isPublicRepositoryUrl(repoUrl))) {
            throw new Error('Enter a valid public Git repository URL');
        }

        const scanEnv = {
            ...process.env,
            TRIVY_CACHE_DIR: process.env.TRIVY_CACHE_DIR || '/tmp/trivy-cache',
        };
        delete scanEnv.GITHUB_TOKEN;
        delete scanEnv.GITLAB_TOKEN;

        const { stdout } = await execFileAsync(
            'trivy',
            ['repo', '--scanners', 'vuln,misconfig,secret', '--format', 'json', '--quiet', repoUrl],
            {
                timeout: getTimeoutMs(),
                maxBuffer: MAX_OUTPUT_BYTES,
                windowsHide: true,
                env: scanEnv,
            }
        );
        const results = JSON.parse(stdout);

        await Scan.findByIdAndUpdate(
            scanId,
            {
                status: 'completed',
                results,
                summary: { ...summarizeResults(results), completedAt: new Date() },
            },
            { runValidators: true }
        );
        console.info(
            `[repository-scan] completed scan=${scanId} summary=${JSON.stringify(summarizeResults(results))}`
        );
        await refreshScanJob(scan.jobId);
    } catch (error) {
        const details = error.stderr?.toString().trim() || error.message || 'Repository scan failed';
        if (!scan) {
            console.error(`Failed to load repository scan ${scanId}:`, details);
            return;
        }

        console.error(`[repository-scan] failed scan=${scanId} job=${scan.jobId}`, {
            message: error.message,
            code: error.code,
            signal: error.signal,
            killed: error.killed,
            stderr: error.stderr?.toString().trim().slice(0, 2000),
        });

        try {
            await Scan.findByIdAndUpdate(
                scanId,
                { status: 'failed', summary: { error: details } },
                { runValidators: true }
            );
            await refreshScanJob(scan.jobId);
        } catch (updateError) {
            console.error(`Failed to save repository scan failure for ${scanId}:`, updateError.message);
        }
    }
}

exports.createRepositoryScan = async (repoUrl, jobId) => {
    let job;
    if (jobId) {
        job = await ScanJob.findById(jobId);
        if (!job) throw new Error(`ScanJob '${jobId}' not found`);
    } else {
        job = await ScanJob.create({ status: 'pending', totalScans: 1 });
    }

    return Scan.create({
        type: 'repository',
        jobId: job._id,
        repoUrl,
        tool: 'trivy',
        status: 'pending',
    });
};

exports.startRepositoryScan = (scan) => {
    return executeRepositoryScan(scan._id, scan.repoUrl);
};
