import { PrismaClient } from '@prisma/client';

const globalForPrisma = globalThis as unknown as {
  __pipelineGuardPrisma?: PrismaClient;
};

export const prisma =
  globalForPrisma.__pipelineGuardPrisma ??
  new PrismaClient({
    log: process.env.NODE_ENV === 'development' ? ['warn', 'error'] : ['error'],
  });

if (process.env.NODE_ENV !== 'production') {
  globalForPrisma.__pipelineGuardPrisma = prisma;
}

export * from '@prisma/client';
export * from './audit.js';
