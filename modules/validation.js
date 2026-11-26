'use strict';

const { validationResult } = require('express-validator');

// Turns the errors collected by express-validator into a 400 response.
// Put it after the validation chains in a route:
//   router.post('/scans', body('accountId').isLength({ min: 12, max: 12 }), handleValidationErrors, handler)
function handleValidationErrors(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    const details = errors.array().map(({ location, path, param, msg }) => ({
      location,
      field: path || param,
      message: msg,
    }));

    return res.status(400).json({
      message: 'Invalid request input',
      errors: details,
    });
  }
  next();
}

module.exports = { handleValidationErrors };
