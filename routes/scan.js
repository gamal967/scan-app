'use strict';

const express = require('express');
const { body, param } = require('express-validator');

const Scan = require('../controllers/Scan');
const Repository = require('../controllers/Repository');
const { handleValidationErrors } = require('../modules/validation');

const router = express.Router();

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];

// Read endpoints

router.get(
  '/scans/:scanId',
  param('scanId').isString().trim().notEmpty().withMessage('scanId is required'),
  handleValidationErrors,
  Scan.getScan
);

router.post(
  '/post/scan',
  body('aws').custom((value, { req }) => {
    if (
      value === undefined &&
      req.body?.docker === undefined &&
      req.body?.repository === undefined
    ) {
      throw new Error('At least one of aws, docker, or repository must be provided');
    }
    return true;
  }),
  body('aws').optional().isObject().withMessage('aws must be an object when provided'),
  body('aws.accountId')
    .if((value, { req }) => req.body.aws !== undefined)
    .isString()
    .withMessage('aws.accountId must be a string')
    .matches(/^\d{12}$/)
    .withMessage('aws.accountId must be a 12-digit AWS account ID'),
  body('aws.scanId')
    .if((value, { req }) => req.body.aws !== undefined)
    .isString()
    .notEmpty()
    .withMessage('aws.scanId is required'),
  body('aws.status')
    .if((value, { req }) => req.body.aws !== undefined)
    .optional()
    .isIn(['pending', 'running', 'completed', 'failed'])
    .withMessage('aws.status must be pending, running, completed, or failed'),
  body('aws.findings')
    .if((value, { req }) => req.body.aws !== undefined)
    .isArray()
    .withMessage('aws.findings must be an array'),
  body('aws.findings.*.id')
    .if((value, { req }) => req.body.aws !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding id is required'),
  body('aws.findings.*.title')
    .if((value, { req }) => req.body.aws !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding title is required'),
  body('aws.findings.*.severity')
    .if((value, { req }) => req.body.aws !== undefined)
    .toLowerCase()
    .isIn(SEVERITIES)
    .withMessage(`severity must be one of: ${SEVERITIES.join(', ')}`),
  body('aws.findings.*.service')
    .if((value, { req }) => req.body.aws !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding service is required'),
  body('aws.findings.*.ruleId')
    .if((value, { req }) => req.body.aws !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding ruleId is required'),
  body('aws.findings.*.status')
    .if((value, { req }) => req.body.aws !== undefined)
    .optional()
    .toLowerCase()
    .isIn(['active', 'resolved', 'suppressed'])
    .withMessage('status must be active, resolved, or suppressed'),
  body('docker').optional().isObject().withMessage('docker must be an object when provided'),
  body('docker.image')
    .if((value, { req }) => req.body.docker !== undefined)
    .isString()
    .withMessage('docker.image must be a string')
    .trim()
    .notEmpty()
    .withMessage('docker.image is required')
    .matches(/^[a-zA-Z0-9][a-zA-Z0-9._/:@-]*$/)
    .withMessage('docker.image must be a valid Docker image reference'),
  body('docker.tool')
    .if((value, { req }) => req.body.docker !== undefined)
    .isIn(['trivy', 'grype'])
    .withMessage('docker.tool must be trivy or grype'),
  body('repository')
    .optional()
    .isObject()
    .withMessage('repository must be an object when provided'),
  body('repository.repoUrl')
    .if((value, { req }) => req.body.repository !== undefined)
    .isString()
    .withMessage('repository.repoUrl must be a string')
    .bail()
    .trim()
    .notEmpty()
    .withMessage('repository.repoUrl is required')
    .bail()
    .custom(Repository.isPublicRepositoryUrl)
    .withMessage('Enter a valid public Git repository URL'),
  handleValidationErrors,
  Scan.postScan
);

module.exports = router;
