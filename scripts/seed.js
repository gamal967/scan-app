'use strict';

// Load .env before anything reads process.env (Node 20.6+ built-in).
try {
  process.loadEnvFile();
} catch (error) {
  if (error.code !== 'ENOENT') throw error;
}

const mongoose = require('mongoose');
const Scan = require('../models/Scan');

const sampleScan = {
  accountId: '123456789012',
  scanId: 'scan-unique-id',
  tool: 'trivy',
  status: 'completed',
  results: [
    {
      id: 'finding-001',
      title: 'S3 bucket allows public access',
      severity: 'critical',
      service: 'S3',
      resourceType: 'AWS::S3::Bucket',
      resourceId: 'demo-public-assets',
      region: 'eu-west-1',
      status: 'active',
      summary: 'The bucket policy permits public access.',
      recommendation: 'Restrict access to intended principals.',
      firstSeen: '2026-11-20',
      ruleId: 'S3_PUBLIC_ACCESS_DEMO',
    },
  ],
};

async function main() {
  const mongoUri = process.env.MONGODB_URI;

  if (!mongoUri) {
    throw new Error('MONGODB_URI is not set. Copy .env.example to .env and fill it in.');
  }

  await mongoose.connect(mongoUri, { serverSelectionTimeoutMS: 10000 });

  let scan = await Scan.findOne({ scanId: sampleScan.scanId });

  if (scan) {
    scan.set(sampleScan);
  } else {
    scan = new Scan({ ...sampleScan, type: 'aws' });
  }

  await scan.save();

  console.log(
    `Seeded scan '${scan.scanId}' for account ${scan.accountId} ` +
      `with ${scan.results.length} finding(s)`
  );
}

main()
  .catch((error) => {
    console.error('Seed failed:', error.message);
    process.exitCode = 1;
  })
  .finally(async () => {
    await mongoose.disconnect();
  });
