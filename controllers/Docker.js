'use strict';

const { execFile } = require('node:child_process');
const { promisify } = require('node:util');

const Scan = require('../models/Scan');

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

async function executeDockerScan(scanId, image, tool) {
    try {
        await Scan.findByIdAndUpdate(scanId, { status: 'running' }, { runValidators: true });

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
                summary: { tool, image, completedAt: new Date() },
            },
            { new: true, runValidators: true }
        );
    } catch (error) {
        const details = error.stderr?.toString().trim() || error.message || 'Docker scan failed';
        try {
            await Scan.findByIdAndUpdate(
                scanId,
                {
                    status: 'failed',
                    summary: { tool, image, error: details },
                },
                { runValidators: true }
            );
        } catch (updateError) {
            console.error(`Failed to save Docker scan failure for ${scanId}:`, updateError.message);
        }
    }
}

exports.createDockerScan = async (image, tool) => Scan.create({
    type: 'docker',
    image,
    tool,
    status: 'pending',
});

exports.startDockerScan = (scan) => {
    void executeDockerScan(scan._id, scan.image, scan.tool);
};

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
