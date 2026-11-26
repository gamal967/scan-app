
const Scan = require('../models/Scan');
const { validationResult } = require('express-validator');

exports.postScanAWS = async (req, res, next) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }

    const { accountId, scanId, findings, status = 'completed' } = req.body;

    try {
        const scanToSave = new Scan({
            type: 'aws',
            accountId,
            scanId,
            status,
            results: findings,
            summary: {},
        });
        await scanToSave.validate();

        const result = await Scan.findOneAndUpdate(
            { type: 'aws', accountId: scanToSave.accountId, scanId: scanToSave.scanId },
            {
                $set: {
                    scanId: scanToSave.scanId,
                    type: scanToSave.type,
                    status: scanToSave.status,
                    results: scanToSave.results,
                    summary: scanToSave.summary,
                },
            },
            {
                new: true,
                upsert: true,
                runValidators: true,
                setDefaultsOnInsert: true,
                includeResultMetadata: true,
            }
        );

        const created = result.lastErrorObject?.updatedExisting === false;
        console.log(created ? 'Create AWS scan' : 'Update AWS scan');
        res.status(created ? 201 : 200).json({
            message: created
                ? 'Scan data created successfully'
                : 'Scan data updated successfully',
            data: result.value,
        });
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
