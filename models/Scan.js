
const mongoose = require('mongoose');

const scanSchema = new mongoose.Schema(
  {
    // Scan type
    type: {
      type: String,
      enum: ['aws', 'docker', 'repository'],
      required: true,
    },

    // ScanJob reference
    jobId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: 'ScanJob',
      required: true,
    },

    // Docker only
    image: {
      type: String,
      trim: true,
      required: function () {
        return this.type === 'docker';
      },
      validate: {
        validator: function (value) {
          return this.type === 'docker' || value == null;
        },
        message: 'Image is only allowed for Docker scans',
      },
    },

    // Repository only
    repoUrl: {
      type: String,
      trim: true,
      required: function () {
        return this.type === 'repository';
      },
      validate: {
        validator: function (value) {
          return this.type === 'repository' || value == null;
        },
        message: 'Repository URL is only allowed for Repository scans',
      },
    },

    // Docker only
    tool: {
      type: String,
      enum: ['trivy', 'grype'],
      required: function () {
        return this.type === 'docker';
      },
      validate: {
        validator: function (value) {
          return this.type === 'docker' || value == null;
        },
        message: 'Tool is only allowed for Docker scans',
      },
    },

    status: {
      type: String,
      enum: ['pending', 'running', 'completed', 'failed'],
      default: 'pending',
    },

    results: {
      type: mongoose.Schema.Types.Mixed,
      default: [],
    },

    // AWS only
    accountId: {
      type: String,
      trim: true,
      match: /^\d{12}$/,
    },

    // AWS provider scan identifier
    scanId: {
      type: String,
      trim: true,
    },

    summary: {
      type: mongoose.Schema.Types.Mixed,
      default: {},
    },
  },
  {
    timestamps: {
      createdAt: true,
      updatedAt: false,
    },
    collection: 'scans',
  }
);

scanSchema.index({ jobId: 1 });
scanSchema.index({ accountId: 1 });
scanSchema.index({ scanId: 1 }, { sparse: true });
scanSchema.index({ type: 1, createdAt: -1 });

module.exports = mongoose.model('Scan', scanSchema);
