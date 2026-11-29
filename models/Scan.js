
const mongoose = require('mongoose');

const scanSchema = new mongoose.Schema(
  {
    // Scan type
    type: {
      type: String,
      enum: ['aws', 'docker', 'repository', 'eks', 'url'],
      required: true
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

    // EKS only
    clusterArn: {
      type: String,
      trim: true,
      required: function () {
        return this.type === 'eks';
      },
      validate: {
        validator: function (value) {
          return this.type === 'eks' || value == null;
        },
        message: 'Cluster ARN is only allowed for EKS scans',
      },
    },

    // URL domain scan
    url: {
      type: String,
      trim: true,
      required: function () {
        return this.type === 'url';
      },
      validate: {
        validator: function (value) {
          if (this.type !== 'url') return value == null;
          if (typeof value !== 'string') return false;

          try {
            const parsedUrl = new URL(value);
            return ['http:', 'https:'].includes(parsedUrl.protocol)
              && Boolean(parsedUrl.hostname)
              && !parsedUrl.username
              && !parsedUrl.password;
          } catch {
            return false;
          }
        },
        message: 'A valid HTTP or HTTPS URL is required for URL scans',
      },
    },

    // Docker & Repository only
    tool: {
      type: String,
      enum: ['trivy', 'grype', 'testssl'],
      required: function () {
        return ['docker', 'repository', 'url'].includes(this.type);
      },
      validate: {
        validator: function (value) {
          if (this.type === 'docker') {
            return ['trivy', 'grype'].includes(value);
          }

          if (this.type === 'repository') {
            return value === 'trivy';
          }

          if (this.type === 'url') {
            return value === 'testssl';
          }

          return value == null;
        },
        message: 'Invalid tool for this scan type',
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
scanSchema.index({ clusterArn: 1 });
scanSchema.index({ type: 1, createdAt: -1 });
scanSchema.index({ createdAt: 1 }, { expireAfterSeconds: 3600 });

module.exports = mongoose.model('Scan', scanSchema);
