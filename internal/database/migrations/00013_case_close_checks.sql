-- +goose Up
ALTER TABLE cases
    ADD CONSTRAINT cases_closure_reason_check CHECK (closure_reason IN
        ('FALSE_POSITIVE','BENIGN_TRUE_POSITIVE','AUTHORIZED_ACTIVITY','DUPLICATE',
         'INSUFFICIENT_EVIDENCE','CONFIRMED_THREAT','OTHER','MERGED')),
    ADD CONSTRAINT cases_conclusion_length_check CHECK (char_length(conclusion) BETWEEN 1 AND 10000),
    ADD CONSTRAINT cases_closed_fields_check CHECK (status <> 'CLOSED' OR
        (outcome IS NOT NULL AND closure_reason IS NOT NULL AND closed_at IS NOT NULL));
ALTER TABLE case_alerts
    ADD CONSTRAINT case_alerts_outcome_check CHECK (outcome IN ('MALICIOUS','ACCEPTED')),
    ADD CONSTRAINT case_alerts_closure_reason_check CHECK (closure_reason IN
        ('FALSE_POSITIVE','BENIGN_TRUE_POSITIVE','AUTHORIZED_ACTIVITY','DUPLICATE',
         'INSUFFICIENT_EVIDENCE','CONFIRMED_THREAT','OTHER','MERGED'));

-- +goose Down
ALTER TABLE case_alerts
    DROP CONSTRAINT case_alerts_closure_reason_check,
    DROP CONSTRAINT case_alerts_outcome_check;
ALTER TABLE cases
    DROP CONSTRAINT cases_closed_fields_check,
    DROP CONSTRAINT cases_conclusion_length_check,
    DROP CONSTRAINT cases_closure_reason_check;
