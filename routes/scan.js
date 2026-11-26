'use strict';

const express = require('express');
const { body } = require('express-validator');

const AWS = require('../controllers/AWS');
const { handleValidationErrors } = require('../modules/validation');

const router = express.Router();

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'informational'];

// Read endpoints

router.get('/scans/:scanId', AWS.getScanAWS);

router.post(
  '/post/scan',
  body('accountId')
    .isString()
    .withMessage('accountId must be a string')
    .matches(/^\d{12}$/)
    .withMessage('accountId must be a 12-digit AWS account ID'),
  body('scanId').isString().notEmpty().withMessage('scanId is required'),
  body('status').optional().isIn(['pending', 'running', 'completed', 'failed'])
    .withMessage('status must be pending, running, completed, or failed'),
  body('findings').isArray().withMessage('findings must be an array'),
  body('findings.*.id').isString().notEmpty().withMessage('finding id is required'),
  body('findings.*.title').isString().notEmpty().withMessage('finding title is required'),
  body('findings.*.severity')
    .toLowerCase()
    .isIn(SEVERITIES)
    .withMessage(`severity must be one of: ${SEVERITIES.join(', ')}`),
  body('findings.*.service').isString().notEmpty().withMessage('finding service is required'),
  body('findings.*.ruleId').isString().notEmpty().withMessage('finding ruleId is required'),
  body('findings.*.status')
    .optional()
    .toLowerCase()
    .isIn(['active', 'resolved', 'suppressed'])
    .withMessage('status must be active, resolved, or suppressed'),
  handleValidationErrors,
  AWS.postScanAWS
);

module.exports = router;
