'use strict';

const mongoose = require('mongoose');
const AWS = require('./AWS');
const Docker = require('./Docker');
const ScanModel = require('../models/Scan');

exports.getScan = async (req, res, next) => {
  const { scanId } = req.params;

  try {
    let scan = null;

    if (mongoose.isValidObjectId(scanId)) {
      scan = await ScanModel.findById(scanId);
    }

    if (!scan) {
      scan = await ScanModel.findOne({ type: 'aws', scanId });
    }

    if (!scan) {
      return res.status(404).json({ message: `Scan '${scanId}' not found` });
    }

    if (scan.status === 'pending' || scan.status === 'running') {
      return res.status(202).json({
        message: 'Scan is still in progress; the report has not been deleted',
        data: scan,
      });
    }

    const deletedScan = await ScanModel.findOneAndDelete({
      _id: scan._id,
      status: { $in: ['completed', 'failed'] },
    });

    if (!deletedScan) {
      return res.status(404).json({ message: `Scan '${scanId}' not found` });
    }

    return res.json({ data: deletedScan, deleted: true });
  } catch (error) {
    return next(error);
  }
};

exports.postScan = async (req, res, next) => {
  try {
    const awsScan = req.body.aws
      ? await AWS.saveAwsMockScan(req.body.aws)
      : null;
    let dockerScan = null;

    if (req.body.docker) {
      dockerScan = await Docker.createDockerScan(
        req.body.docker.image,
        req.body.docker.tool
      );
    }

    res.status(dockerScan ? 202 : 201).json({
      data: {
        aws: awsScan,
        docker: dockerScan,
      },
    });

    if (dockerScan) Docker.startDockerScan(dockerScan);
  } catch (error) {
    next(error);
  }
};
