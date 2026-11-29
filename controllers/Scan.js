'use strict';

const mongoose = require('mongoose');
const AWS = require('./AWS');
const EKS = require('./EKS');
const Docker = require('./Docker');
const Repository = require('./Repository');
const UrlScan = require('./url');
const ScanModel = require('../models/Scan');
const ScanJob = require('../models/ScanJob');

async function cleanupFailedScanJob(jobId) {
  try {
    await ScanModel.deleteMany({ jobId });
  } catch (error) {
    return { step: 'delete scans', error };
  }

  try {
    await ScanJob.findByIdAndDelete(jobId);
  } catch (error) {
    return { step: 'delete job', error };
  }

  return null;
}

exports.getScan = async (req, res, next) => {
  const { scanId } = req.params;

  try {
    const scanJob = mongoose.isValidObjectId(scanId)
      ? await ScanJob.findById(scanId)
      : null;

    if (scanJob) {
      const scans = await ScanModel.find({ jobId: scanJob._id }).sort({ createdAt: 1 });
      const report = {
        jobId: scanJob._id,
        status: scanJob.status,
        totalScans: scanJob.totalScans,
        completedScans: scanJob.completedScans,
        failedScans: scanJob.failedScans,
        scans,
      };

      if (scanJob.status === 'pending' || scanJob.status === 'running') {
        return res.status(202).json({
          message: 'Scan job is still in progress',
          data: report,
        });
      }

      await ScanModel.deleteMany({
        jobId: scanJob._id,
        status: { $in: ['completed', 'failed'] },
      });
      return res.json({ data: report, deleted: true });
    }

    let scan = null;

    if (mongoose.isValidObjectId(scanId)) {
      scan = await ScanModel.findById(scanId);
    }

    if (!scan) {
      scan = await ScanModel.findOne({ type: 'aws', scanId });
    }

    if (!scan) {
      scan = await ScanModel.findOne({ type: 'eks', scanId });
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
  let scanJob;

  try {
    const totalScans = Number(Boolean(req.body.aws))
      + Number(Boolean(req.body.eks))
      + Number(Boolean(req.body.docker))
      + Number(Boolean(req.body.repository))
      + Number(Boolean(req.body.url));
    scanJob = new ScanJob({
      status: 'pending',
      totalScans,
    });
    await scanJob.save();

    const awsScan = req.body.aws
      ? await AWS.saveAwsMockScan(req.body.aws, scanJob._id)
      : null;
    const eksScan = req.body.eks
      ? await EKS.saveEksMockScan(req.body.eks, scanJob._id)
      : null;
    let dockerScan = null;

    if (req.body.docker) {
      dockerScan = await Docker.createDockerScan(
        req.body.docker.image,
        req.body.docker.tool,
        scanJob._id
      );
    }

    const repositoryScan = req.body.repository
      ? await Repository.createRepositoryScan(req.body.repository.repoUrl, scanJob._id)
      : null;
    const urlScan = req.body.url
      ? await UrlScan.createUrlScan(req.body.url, scanJob._id)
      : null;

    res.status(dockerScan || repositoryScan || urlScan ? 202 : 201).json({
      data: {
        jobId: scanJob._id,
        aws: awsScan,
        eks: eksScan,
        docker: dockerScan,
        repository: repositoryScan,
        url: urlScan,
      },
    });

    void (async () => {
      if (dockerScan) {
        try {
          await Docker.startDockerScan(dockerScan);
        } catch (error) {
          console.error(`Docker scan failed for ScanJob ${scanJob._id}:`, error.message);
        }
      }

      if (repositoryScan) {
        try {
          await Repository.startRepositoryScan(repositoryScan);
        } catch (error) {
          console.error(`Repository scan failed for ScanJob ${scanJob._id}:`, error.message);
        }
      }

      if (urlScan) {
        try {
          await UrlScan.startUrlScan(urlScan);
        } catch (error) {
          console.error(`URL scan failed for ScanJob ${scanJob._id}:`, error.message);
        }
      }
    })();
  } catch (error) {
    if (scanJob) {
      const cleanupFailure = await cleanupFailedScanJob(scanJob._id);
      if (cleanupFailure) {
        console.error(
          `Failed to clean up ScanJob ${scanJob._id} after scan creation failed (${cleanupFailure.step}):`,
          cleanupFailure.error.message
        );
      }
    }

    return next(error);
  }
};
