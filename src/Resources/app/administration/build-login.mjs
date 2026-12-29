import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const root = path.dirname(fileURLToPath(import.meta.url));
await build({
    entryPoints: [path.join(root, 'src/login.js')],
    outfile: path.join(root, '../../public/login/guard25-login.js'),
    bundle: true,
    format: 'iife',
    platform: 'browser',
    target: 'es2022',
    minify: true,
    loader: { '.twig': 'text' },
});
