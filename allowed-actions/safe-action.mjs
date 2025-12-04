/**
 * This is a "legitimate" server action in the allowed directory.
 */

export async function safeAction(formData) {
    console.log('[SAFE] Executing safe action');
    return { message: 'This is a safe action' };
}
