'use strict';

const Scan = require('../models/Scan');
const ScanJob = require('../models/ScanJob');
const { refreshScanJob } = require('../modules/scanJob');
const { validationResult } = require('express-validator');

exports.saveEksMockScan = async ({ clusterArn, scanId, findings, status = 'completed' }, jobId) => {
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
        type: 'eks',
        jobId: job._id,
        clusterArn,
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

exports.postScanEKS = async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { clusterArn, scanId } = req.body;

    try {
        const savedScan = await exports.saveEksMockScan(req.body);
        return res.status(201).json({ data: savedScan });
    } catch (error) {
        console.error('Error saving EKS scan data:', error);

        if (error.code === 11000) {
            return res.status(409).json({
                message: `Cluster '${clusterArn}' or scan '${scanId}' already exists`,
            });
        }

        if (error.name === 'ValidationError') {
            return res.status(400).json({
                message: 'Invalid EKS scan data',
                errors: Object.values(error.errors).map((item) => item.message),
            });
        }

        return res.status(500).json({
            message: 'Failed to save EKS scan data',
            error: error.message,
        });
    }
};

exports.getScanEKS = async (req, res) => {
    try {
        const scan = await Scan.findOne({ type: 'eks', scanId: req.params.scanId });

        if (!scan) {
            return res.status(404).json({
                message: `EKS scan '${req.params.scanId}' not found`,
            });
        }

        return res.json({ data: scan });
    } catch (error) {
        console.error('Error fetching EKS scan:', error);
        return res.status(500).json({
            message: 'Failed to fetch EKS scan',
            error: error.message,
        });
    }
};
