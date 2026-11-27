
const Scan = require('../models/Scan');
const ScanJob = require('../models/ScanJob');
const { refreshScanJob } = require('../modules/scanJob');
const { validationResult } = require('express-validator');

exports.saveAwsMockScan = async ({ accountId, scanId, findings, status = 'completed' }, jobId) => {
    let job;
    if (jobId) {
        job = await ScanJob.findById(jobId);
        if (!job) throw new Error(`ScanJob '${jobId}' not found`);
    } else {
        job = new ScanJob({
            status: 'pending',
            totalScans: 1,
        });
    }

    const bySeverity = (findings || []).reduce((counts, finding) => {
        const severity = String(finding.severity || 'unknown').toLowerCase();
        counts[severity] = (counts[severity] || 0) + 1;
        return counts;
    }, {});

    const scan = new Scan({
        type: 'aws',
        jobId: job._id,
        accountId,
        scanId,
        status,
        results: findings,
        summary: { findingCount: (findings || []).length, bySeverity },
    });

    await Promise.all([job.validate(), scan.validate()]);
    if (!jobId) await job.save();
    const savedScan = await scan.save();
    await refreshScanJob(job._id);
    return savedScan;
};

exports.postScanAWS = async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { accountId, scanId } = req.body;

    try {
        const savedScan = await exports.saveAwsMockScan(req.body);
        res.status(201).json({ data: savedScan });
    } catch (error) {
        console.error('Error saving scan data:', error);

        if (error.code === 11000) {
            return res.status(409).json({
                message: `Account '${accountId}' or scan '${scanId}' already exists`,
            });
        }

        if (error.name === 'ValidationError') {
            return res.status(400).json({
                message: 'Invalid scan data',
                errors: Object.values(error.errors).map((item) => item.message),
            });
        }

        res.status(500).json({ message: 'Failed to save scan data', error: error.message });
    }
};

// exports.getScansAWS = async (req, res, next) => {
//     const includeResults = req.query.includeResults === 'true' || req.query.includeFindings === 'true';
//     const projection = includeResults ? {} : { results: 0 };

//     try {
//         const scans = await Scan.find({ type: 'aws' }, projection).sort({ createdAt: -1 });
//         res.json({ count: scans.length, data: scans });
//     } catch (error) {
//         console.error('Error fetching scans:', error);
//         res.status(500).json({ message: 'Failed to fetch scans', error: error.message });
//     }
// };

exports.getScanAWS = async (req, res, next) => {
    try {
        const scan = await Scan.findOne({ type: 'aws', scanId: req.params.scanId });

        if (!scan) {
            return res.status(404).json({
                message: `Scan '${req.params.scanId}' not found`,
            });
        }

        res.json({ data: scan });
    } catch (error) {
        console.error('Error fetching scan:', error);
        res.status(500).json({ message: 'Failed to fetch scan', error: error.message });
    }
};
