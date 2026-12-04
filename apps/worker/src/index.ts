import { existsSync } from 'node:fs';
import { hostname } from 'node:os';
import { resolve } from 'node:path';
import { prisma } from '@pipelineguard/db';
import { logSafe } from '@pipelineguard/shared';
import { processSingleDurableJob, recoverStaleProcessingJobs } from './processor.js';

for (const candidate of [resolve(process.cwd(), '.env'), resolve(process.cwd(), '../../.env')]) {
  if (existsSync(candidate)) {
    process.loadEnvFile(candidate);
    break;
  }
}

const workerId = `worker-${hostname()}-${process.pid}`;
const pollIntervalMs = Number(process.env.WORKER_POLL_INTERVAL_MS || 2000);
const heartbeatIntervalMs = Number(process.env.WORKER_HEARTBEAT_INTERVAL_MS || 10000);

let running = true;
let processedCount = 0;
let failedCount = 0;

async function writeHeartbeat() {
  try {
    const queueLagCount = await prisma.durableJob.count({
      where: { status: { in: ['QUEUED', 'FAILED'] } },
    });
    await prisma.workerHeartbeat.upsert({
      where: { workerId },
      create: {
        workerId,
        status: 'HEALTHY',
        queueLagCount,
        processedCount,
        failedCount,
        metadataJson: { pid: process.pid, nodeVersion: process.version },
        lastHeartbeatAt: new Date(),
      },
      update: {
        status: 'HEALTHY',
        queueLagCount,
        processedCount,
        failedCount,
        lastHeartbeatAt: new Date(),
      },
    });
  } catch (err) {
    logSafe('warn', 'Failed to record worker heartbeat', {
      error: err instanceof Error ? err.message : String(err),
    });
  }
}

async function runLoop() {
  logSafe('info', 'PipelineGuard durable worker started', { workerId, pollIntervalMs });
  await recoverStaleProcessingJobs();
  await writeHeartbeat();

  const hbTimer = setInterval(() => {
    void writeHeartbeat();
    void recoverStaleProcessingJobs();
  }, heartbeatIntervalMs);

  while (running) {
    try {
      const didWork = await processSingleDurableJob(workerId);
      if (didWork) {
        processedCount += 1;
        continue;
      }
    } catch (err) {
      failedCount += 1;
      logSafe('error', 'Worker poll cycle error', {
        error: err instanceof Error ? err.message : String(err),
      });
    }
    await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
  }

  clearInterval(hbTimer);
  await prisma.$disconnect();
  logSafe('info', 'PipelineGuard durable worker stopped cleanly', { workerId });
}

process.on('SIGINT', () => {
  running = false;
});
process.on('SIGTERM', () => {
  running = false;
});

void runLoop();
