import jwt from 'jsonwebtoken';
import { Redis } from '@upstash/redis';

const redis = new Redis({
  url: process.env.UPSTASH_REDIS_REST_URL,
  token: process.env.UPSTASH_REDIS_REST_TOKEN,
});

if (!process.env.JWT_SECRET) {
  throw new Error('JWT_SECRET is not defined');
}
const SECRET = process.env.JWT_SECRET;

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    return res.status(405).json({ error: 'Method not allowed' });
  }

  const { proof } = req.body;

  if (!proof || typeof proof !== 'string') {
    return res.status(400).json({ error: 'Missing or invalid proof' });
  }

  try {
    const decoded = jwt.verify(proof, SECRET, { algorithms: ['HS256'] });
    const { nullifier, behavior_score, expiry } = decoded;

    if (!nullifier || typeof nullifier !== 'string') {
      return res.status(400).json({ error: 'Invalid proof: missing nullifier' });
    }
    if (typeof behavior_score !== 'number') {
      return res.status(400).json({ error: 'Invalid proof: missing behavior_score' });
    }
    if (!expiry || typeof expiry !== 'number' || Date.now() > expiry) {
      return res.status(400).json({ error: 'Proof expired' });
    }

    const key = `poh:nullifier:${nullifier}`;
    const set = await redis.set(key, '1', { ex: 86400, nx: true });
    if (!set) {
      return res.status(400).json({ error: 'Proof already used' });
    }

    return res.status(200).json({
      valid: true,
      nullifier,
      human_score: behavior_score,
    });

  } catch (err) {
    if (err instanceof jwt.JsonWebTokenError) {
      return res.status(400).json({ error: 'Invalid proof' });
    }
    console.error('Redis error:', err);
    return res.status(500).json({ error: 'Internal server error' });
  }
}
