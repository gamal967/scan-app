'use strict';

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const Scan = require('../models/Scan');
const ScanJob = require('../models/ScanJob');
const { refreshScanJob } = require('../modules/scanJob');

const execFileAsync = promisify(execFile);
const MAX_OUTPUT_BYTES = 50 * 1024 * 1024;
const DEFAULT_TIMEOUT_MS = 30 * 60 * 1000;

function getTimeoutMs() {
    const configuredTimeout = Number(process.env.DOCKER_SCAN_TIMEOUT_MS);
    return Number.isFinite(configuredTimeout) && configuredTimeout > 0
        ? configuredTimeout
        : DEFAULT_TIMEOUT_MS;
}

function getCommand(tool, image) {
    if (tool === 'trivy') {
        return { command: 'trivy', args: ['image', '--format', 'json', '--quiet', image] };
    }

    return { command: 'grype', args: [image, '--output', 'json'] };
}

function summarizeDockerResults(tool, results) {
    if (tool === 'grype') {
        return { vulnerabilities: results.matches?.length || 0 };
    }

    const summary = { vulnerabilities: 0, secrets: 0, misconfigurations: 0 };
    for (const result of results.Results || []) {
        summary.vulnerabilities += result.Vulnerabilities?.length || 0;
        summary.secrets += result.Secrets?.length || 0;
        summary.misconfigurations += result.Misconfigurations?.length || 0;
    }
    return summary;
}

async function executeDockerScan(scanId, image, tool) {
    const scan = await Scan.findById(scanId).select('jobId');

    try {
        console.info(`[docker-scan] started scan=${scanId} job=${scan.jobId}`);
        await Scan.findByIdAndUpdate(scanId, { status: 'running' }, { runValidators: true });
        await refreshScanJob(scan.jobId);

        const { command, args } = getCommand(tool, image);
        const { stdout } = await execFileAsync(command, args, {
            timeout: getTimeoutMs(),
            maxBuffer: MAX_OUTPUT_BYTES,
            windowsHide: true,
        });
        const results = JSON.parse(stdout);

        await Scan.findByIdAndUpdate(
            scanId,
            {
                status: 'completed',
                results,
                summary: {
                    tool,
                    image,
                    ...summarizeDockerResults(tool, results),
                    completedAt: new Date(),
                },
            },
            { new: true, runValidators: true }
        );
        console.info(
            `[docker-scan] completed scan=${scanId} summary=${JSON.stringify(summarizeDockerResults(tool, results))}`
        );
        await refreshScanJob(scan.jobId);
    } catch (error) {
        const details = error.stderr?.toString().trim() || error.message || 'Docker scan failed';
        console.error(`[docker-scan] failed scan=${scanId} job=${scan.jobId}`, {
            message: error.message,
            code: error.code,
            signal: error.signal,
            killed: error.killed,
            stderr: error.stderr?.toString().trim().slice(0, 2000),
        });
        try {
            await Scan.findByIdAndUpdate(
                scanId,
                {
                    status: 'failed',
                    summary: { tool, image, error: details },
                },
                { runValidators: true }
            );
            await refreshScanJob(scan.jobId);
        } catch (updateError) {
            console.error(`Failed to save Docker scan failure for ${scanId}:`, updateError.message);
        }
    }
}

exports.createDockerScan = async (image, tool, jobId) => {
    let job;
    if (jobId) {
        job = await ScanJob.findById(jobId);
        if (!job) throw new Error(`ScanJob '${jobId}' not found`);
    } else {
        job = await ScanJob.create({ status: 'pending', totalScans: 1 });
    }

    return Scan.create({
        type: 'docker',
        jobId: job._id,
        image,
        tool,
        status: 'pending',
    });
};

exports.startDockerScan = (scan) => executeDockerScan(scan._id, scan.image, scan.tool);

exports.postScanDocker = async (req, res, next) => {
    const { image, tool } = req.body;

    try {
        const scan = await exports.createDockerScan(image, tool);

        res.status(202).json(scan);
        exports.startDockerScan(scan);
    } catch (error) {
        next(error);
    }
};
