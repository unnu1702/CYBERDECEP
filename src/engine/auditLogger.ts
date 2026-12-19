import crypto from 'node:crypto';
import type {
  AuditChainVerification,
  DecisionRecord,
  SelectionDecision,
} from '../types/deception.ts';

const GENESIS_HASH = '0'.repeat(64);

export function computeRecordHash(
  payload: Omit<DecisionRecord, 'record_hash'>,
): string {
  const canonical = JSON.stringify(payload);
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export function createChainedDecisionRecord(
  sessionId: string,
  decision: SelectionDecision,
  previousRecord?: DecisionRecord,
): DecisionRecord {
  const prevHash = previousRecord ? previousRecord.record_hash : GENESIS_HASH;
  const base: Omit<DecisionRecord, 'record_hash'> = {
    decision_id: crypto.randomUUID(),
    logged_at: new Date().toISOString(),
    session_id: sessionId,
    prev_hash: prevHash,
    ...decision,
  };
  const recordHash = computeRecordHash(base);
  return {
    ...base,
    record_hash: recordHash,
  };
}

export function verifyAuditChain(records: DecisionRecord[]): AuditChainVerification {
  const checkedAt = new Date().toISOString();
  if (!records.length) {
    return {
      valid: true,
      total_records: 0,
      broken_at_index: null,
      broken_decision_id: null,
      checked_at: checkedAt,
    };
  }

  for (let i = 0; i < records.length; i += 1) {
    const rec = records[i];
    const expectedPrev = i === 0 ? GENESIS_HASH : records[i - 1].record_hash;
    if (rec.prev_hash !== expectedPrev) {
      return {
        valid: false,
        total_records: records.length,
        broken_at_index: i,
        broken_decision_id: rec.decision_id,
        checked_at: checkedAt,
      };
    }

    const { record_hash, ...withoutHash } = rec;
    const recomputed = computeRecordHash(withoutHash);
    if (recomputed !== record_hash) {
      return {
        valid: false,
        total_records: records.length,
        broken_at_index: i,
        broken_decision_id: rec.decision_id,
        checked_at: checkedAt,
      };
    }
  }

  return {
    valid: true,
    total_records: records.length,
    broken_at_index: null,
    broken_decision_id: null,
    checked_at: checkedAt,
  };
}
