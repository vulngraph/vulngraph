-- +goose Up
-- Disk inventory was the only VM producer of runs_image. Reclassify its rows
-- without refreshing their clocks. edge_type belongs to the sorting key.
INSERT INTO graph_edges (src_id, src_type, dst_id, dst_type, edge_type, properties, synced_at)
SELECT src_id, src_type, dst_id, dst_type, 'holds_image', properties, synced_at
FROM graph_edges WHERE edge_type = 'runs_image' AND dst_type = 'container_image'
AND src_type IN ('ec2_instance', 'gce_instance', 'azure_vm');

ALTER TABLE graph_edges DELETE WHERE edge_type = 'runs_image' AND dst_type = 'container_image'
AND src_type IN ('ec2_instance', 'gce_instance', 'azure_vm') SETTINGS mutations_sync = 1;

-- +goose Down
-- Inventory cannot establish execution, including on downgrade.
SELECT 1;
