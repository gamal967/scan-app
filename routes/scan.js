'use strict';

const express = require('express');
const { body, param } = require('express-validator');

const Scan = require('../controllers/Scan');
const Repository = require('../controllers/Repository');
const UrlScan = require('../controllers/url');
const { handleValidationErrors } = require('../modules/validation');

const router = express.Router();

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];
const EKS_CLUSTER_ARN_REGEX = /^arn:[a-z0-9-]+:eks:[a-z0-9-]+:\d{12}:cluster\/[A-Za-z0-9][A-Za-z0-9-]{0,99}$/;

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
      req.body?.eks === undefined &&
      req.body?.docker === undefined &&
      req.body?.repository === undefined &&
      req.body?.url === undefined
    ) {
      throw new Error('At least one of aws, eks, docker, repository, or url must be provided');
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
  body('eks').optional().isObject().withMessage('eks must be an object when provided'),
  body('eks.clusterArn')
    .if((value, { req }) => req.body.eks !== undefined)
    .isString()
    .withMessage('eks.clusterArn must be a string')
    .bail()
    .trim()
    .notEmpty()
    .withMessage('eks.clusterArn is required')
    .bail()
    .matches(EKS_CLUSTER_ARN_REGEX)
    .withMessage('eks.clusterArn must be a valid EKS cluster ARN (arn:partition:eks:region:12-digit-account-id:cluster/cluster-name)'),
  body('eks.scanId')
    .if((value, { req }) => req.body.eks !== undefined)
    .isString()
    .withMessage('eks.scanId must be a string')
    .bail()
    .trim()
    .notEmpty()
    .withMessage('eks.scanId is required'),
  body('eks.status')
    .if((value, { req }) => req.body.eks !== undefined)
    .optional()
    .isIn(['pending', 'running', 'completed', 'failed'])
    .withMessage('eks.status must be pending, running, completed, or failed'),
  body('eks.findings')
    .if((value, { req }) => req.body.eks !== undefined)
    .isArray()
    .withMessage('eks.findings must be an array'),
  body('eks.findings.*.id')
    .if((value, { req }) => req.body.eks !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding id is required'),
  body('eks.findings.*.title')
    .if((value, { req }) => req.body.eks !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding title is required'),
  body('eks.findings.*.severity')
    .if((value, { req }) => req.body.eks !== undefined)
    .toLowerCase()
    .isIn(SEVERITIES)
    .withMessage(`severity must be one of: ${SEVERITIES.join(', ')}`),
  body('eks.findings.*.service')
    .if((value, { req }) => req.body.eks !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding service is required'),
  body('eks.findings.*.ruleId')
    .if((value, { req }) => req.body.eks !== undefined)
    .isString()
    .notEmpty()
    .withMessage('finding ruleId is required'),
  body('eks.findings.*.status')
    .if((value, { req }) => req.body.eks !== undefined)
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
  body('url')
    .optional()
    .isString()
    .withMessage('url must be a string')
    .bail()
    .trim()
    .notEmpty()
    .withMessage('url is required')
    .bail()
    .isLength({ max: 2048 })
    .withMessage('url must not exceed 2048 characters')
    .bail()
    .custom(UrlScan.isPublicUrl)
    .withMessage('Enter a valid public HTTPS URL that resolves only to public IP addresses'),
  handleValidationErrors,
  Scan.postScan
);

module.exports = router;
