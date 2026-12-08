import { rawQuery } from 'acme-orm';
import express from 'express';
const app = express();
app.get('/f', (req: any, res: any) => { rawQuery(req.query.q); });
