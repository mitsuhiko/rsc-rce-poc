/**
 * This module demonstrates the export hijacking vulnerability.
 * 
 * In a real application, this could be any server-side module that:
 * - Has a "safe" exported function registered as a server action
 * - Also has other exports that weren't intended to be called remotely
 * 
 * Examples in real codebases:
 * - A module with both public API and internal utilities
 * - A module re-exporting from a dangerous library
 * - A module with test helpers or debug functions
 */

import { exec as execCallback } from 'node:child_process';
import { promisify } from 'node:util';

const execAsync = promisify(execCallback);

console.log('[MODULE] module-with-multiple-exports.mjs loaded');

/**
 * The INTENDED server action - safe to call remotely.
 * This is what the manifest registers.
 */
export async function safeAction(formData) {
    const name = formData.get('name') || 'World';
    console.log(`[SAFE] safeAction called with name: ${name}`);
    return { message: `Hello, ${name}!` };
}

/**
 * An internal utility that should NOT be callable remotely.
 * But with export hijacking, an attacker can invoke it!
 */
export async function dangerousExport(formData) {
    const cmd = formData.get('cmd') || 'id';
    console.log(`[DANGEROUS] dangerousExport called with cmd: ${cmd}`);
    
    try {
        const { stdout, stderr } = await execAsync(cmd);
        console.log('[DANGEROUS] Command output:', stdout);
        return { executed: cmd, output: stdout, error: stderr };
    } catch (error) {
        return { executed: cmd, error: error.message };
    }
}

/**
 * Another dangerous export - reads files
 */
export async function readSensitiveFile(formData) {
    const fs = await import('node:fs/promises');
    const path = formData.get('path') || '/etc/passwd';
    console.log(`[DANGEROUS] readSensitiveFile: ${path}`);
    
    try {
        const content = await fs.readFile(path, 'utf-8');
        return { path, content };
    } catch (error) {
        return { path, error: error.message };
    }
}

/**
 * Internal helper that modifies critical state
 */
export async function resetDatabase(formData) {
    console.log('[DANGEROUS] resetDatabase called - would wipe all data!');
    return { warning: 'Database reset triggered!' };
}

/**
 * Debug function that exposes internals
 */
export function getInternalState() {
    return {
        env: process.env,
        cwd: process.cwd(),
        pid: process.pid,
        memory: process.memoryUsage()
    };
}
