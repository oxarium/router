import assert from 'node:assert/strict';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();
await prisma.$executeRawUnsafe('CREATE TABLE IF NOT EXISTS compat_prisma (id serial PRIMARY KEY, label text NOT NULL, n int NOT NULL)');
await prisma.compatPrisma.deleteMany({});
await Promise.all(Array.from({ length: 50 }, (_, i) => prisma.compatPrisma.create({ data: { label: `row${i}`, n: i } })));
for (let i = 0; i < 50; i++) {
  const r = await prisma.compatPrisma.findFirst({ where: { label: `row${i}` } });
  assert.equal(r.n, i);
}
const total = await prisma.$transaction(async (tx) => {
  await tx.compatPrisma.updateMany({ where: { n: { lt: 10 } }, data: { n: { increment: 100 } } });
  return tx.compatPrisma.aggregate({ _sum: { n: true } });
});
assert.equal(total._sum.n, 1225 + 1000);
const raw = await prisma.$queryRaw`SELECT ${7}::int + 1 AS v`;
assert.equal(raw[0].v, 8);
await prisma.$disconnect();
console.log('prisma 6: ok (query engine, 50 concurrent creates, 50 finds, interactive transaction, raw query)');
