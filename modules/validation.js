'use strict';

const { validationResult } = require('express-validator');

// Turns the errors collected by express-validator into a 400 response.
// Put it after the validation chains in a route:
//   router.post('/scans', body('accountId').isLength({ min: 12, max: 12 }), handleValidationErrors, handler)
function handleValidationErrors(req, res, next) {
  const errors = validationResult(req);
  if (!errors.isEmpty()) {
    return res.status(400).json({ errors: errors.array() });
  }
  next();
}

module.exports = { handleValidationErrors };
