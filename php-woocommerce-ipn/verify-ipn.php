<?php
/**
 * Paykub WooCommerce / PHP 8+ HMAC-SHA256 IPN Webhook Verifier
 * Docs:
 *   - https://paykub.org/docs/woocommerce-plugin
 *   - https://paykub.org/docs/webhooks-hmac-sha256
 */

declare(strict_types=1);

const PAYKUB_MAX_DRIFT_SECONDS = 300;

/**
 * Constant-time HMAC-SHA256 verification against the exact raw HTTP body.
 */
function paykub_verify_signature(string $rawBody, string $signatureHeader, string $ipnSecret): bool
{
    if ($signatureHeader === '' || $ipnSecret === '') {
        return false;
    }

    $expected = 'sha256=' . hash_hmac('sha256', $rawBody, $ipnSecret);
    return hash_equals($expected, trim($signatureHeader));
}

// Entrypoint when invoked as a webhook endpoint
if (PHP_SAPI !== 'cli') {
    header('Content-Type: application/json; charset=utf-8');

    $ipnSecret = getenv('PAYKUB_IPN_SECRET') ?: '';
    $rawBody = file_get_contents('php://input') ?: '';
    $signatureHeader = $_SERVER['HTTP_X_PAYKUB_SIGNATURE'] ?? '';

    if (!paykub_verify_signature($rawBody, $signatureHeader, $ipnSecret)) {
        http_response_code(401);
        echo json_encode(['error' => 'invalid_signature']);
        exit;
    }

    $payload = json_decode($rawBody, true);
    if (!is_array($payload)) {
        http_response_code(400);
        echo json_encode(['error' => 'invalid_json']);
        exit;
    }

    $timestamp = (int) ($payload['timestamp'] ?? 0);
    if (abs(time() - $timestamp) > PAYKUB_MAX_DRIFT_SECONDS) {
        http_response_code(400);
        echo json_encode(['error' => 'timestamp_expired']);
        exit;
    }

    $event = (string) ($payload['event'] ?? '');
    $invoice = is_array($payload['invoice'] ?? null) ? $payload['invoice'] : [];
    $invoiceId = (string) ($invoice['id'] ?? '');
    $orderId = (int) ($invoice['order_id'] ?? 0);

    if ($event === 'invoice.paid' && $invoiceId !== '' && $orderId > 0 && function_exists('wc_get_order')) {
        $order = wc_get_order($orderId);
        if ($order && !$order->is_paid()) {
            $order->payment_complete($invoiceId);
            $order->add_order_note(sprintf('Paykub crypto payment confirmed (Invoice ID: %s).', $invoiceId));
        }
    }

    http_response_code(200);
    echo json_encode(['received' => true, 'invoice_id' => $invoiceId]);
}
