import { prisma } from '@pipelineguard/db';

export async function GET() {
  try {
    await prisma.$queryRaw`SELECT 1`;
    const [queued, failed, deadLetter, heartbeats] = await Promise.all([
      prisma.durableJob.count({ where: { status: 'QUEUED' } }),
      prisma.durableJob.count({ where: { status: 'FAILED' } }),
      prisma.durableJob.count({ where: { status: 'DEAD_LETTER' } }),
      prisma.workerHeartbeat.findMany({ orderBy: { lastHeartbeatAt: 'desc' }, take: 5 }),
    ]);

    const now = Date.now();
    const activeWorkers = heartbeats.filter(
      (h) => now - h.lastHeartbeatAt.getTime() < 60_000,
    ).length;

    return Response.json({
      status: 'ok',
      database: 'connected',
      queue: { queued, failed, deadLetter },
      activeWorkers,
      timestamp: new Date().toISOString(),
    });
  } catch (err) {
    return Response.json(
      {
        status: 'degraded',
        database: 'unavailable',
        error: err instanceof Error ? err.message : 'Database check failed',
      },
      { status: 503 },
    );
  }
}
