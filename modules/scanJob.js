'use strict';

const Scan = require('../models/Scan');
const ScanJob = require('../models/ScanJob');

exports.refreshScanJob = async (jobId) => {
    const job = await ScanJob.findById(jobId).select('totalScans');
    if (!job) return;

    const groupedStatuses = await Scan.aggregate([
        { $match: { jobId } },
        { $group: { _id: '$status', count: { $sum: 1 } } },
    ]);
    const counts = Object.fromEntries(groupedStatuses.map(({ _id, count }) => [_id, count]));
    const completedScans = counts.completed || 0;
    const failedScans = counts.failed || 0;
    const runningScans = counts.running || 0;
    const finishedScans = completedScans + failedScans;

    let status = 'pending';
    if (runningScans > 0 || (finishedScans > 0 && finishedScans < job.totalScans)) {
        status = 'running';
    } else if (finishedScans >= job.totalScans) {
        if (completedScans > 0 && failedScans > 0) status = 'partially_failed';
        else if (failedScans > 0) status = 'failed';
        else status = 'completed';
    }

    await ScanJob.findByIdAndUpdate(
        jobId,
        { status, completedScans, failedScans },
        { runValidators: true }
    );
};
