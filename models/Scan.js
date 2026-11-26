
const mongoose = require('mongoose');

const scanSchema = new mongoose.Schema(
  {
    type: {
      type: String,
      enum: ['aws', 'docker'],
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

scanSchema.index({ accountId: 1 });
scanSchema.index({ scanId: 1 }, { sparse: true });
scanSchema.index({ type: 1, createdAt: -1 });

module.exports = mongoose.model('Scan', scanSchema);
