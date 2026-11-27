
const mongoose = require('mongoose');

const scanJobSchema = new mongoose.Schema(
    {
        status: {
            type: String,
            enum: ['pending', 'running', 'completed', 'partially_failed', 'failed'],
            default: 'pending',
        },

        totalScans: {
            type: Number,
            required: true,
        },

        completedScans: {
            type: Number,
            default: 0,
        },

        failedScans: {
            type: Number,
            default: 0,
        },
    },
    {
        timestamps: true,
        collection: 'scanJobs',
    }
);

module.exports = mongoose.model('ScanJob', scanJobSchema);
