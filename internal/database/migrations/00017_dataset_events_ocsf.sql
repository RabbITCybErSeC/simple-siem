-- +goose Up
TRUNCATE TABLE dataset_events;
ALTER TABLE dataset_events DROP COLUMN event_type;
ALTER TABLE dataset_events
    ADD COLUMN class_uid int NOT NULL,
    ADD COLUMN activity_id int NOT NULL,
    ADD COLUMN type_uid int NOT NULL;
ALTER TABLE dataset_events RENAME COLUMN target_user TO user_name;
ALTER TABLE dataset_events RENAME COLUMN target_host TO dst_host;
ALTER TABLE dataset_events RENAME COLUMN principal_ip TO src_ip;

-- +goose Down
ALTER TABLE dataset_events RENAME COLUMN user_name TO target_user;
ALTER TABLE dataset_events RENAME COLUMN dst_host TO target_host;
ALTER TABLE dataset_events RENAME COLUMN src_ip TO principal_ip;
ALTER TABLE dataset_events
    DROP COLUMN class_uid,
    DROP COLUMN activity_id,
    DROP COLUMN type_uid;
ALTER TABLE dataset_events ADD COLUMN event_type text NOT NULL;
