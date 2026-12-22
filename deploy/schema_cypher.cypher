// TuGraph 建图 DDL：CALL db.createVertexLabel / createEdgeLabel
// 用法：CALL db.import.csv 之外，直接粘贴到 TuGraph Browser 执行即可建 schema

CALL db.createVertexLabel('Vulnerability','id','id',STRING,false,'name',STRING,false,'title',STRING,false,'description',STRING,false,'published',STRING,false,'last_modified',STRING,false,'year',INT64,false,'status',STRING,false,'source',STRING,false,'severity',STRING,false,'cvss_score',DOUBLE,false,'cvss_vector',STRING,false,'cvss_version',STRING,false,'attack_vector',STRING,false,'attack_complexity',STRING,false,'privileges_required',STRING,false,'user_interaction',STRING,false,'scope',STRING,false,'confidentiality',STRING,false,'integrity',STRING,false,'availability',STRING,false,'n_references',INT64,false,'n_products',INT64,false,'n_weaknesses',INT64,false,'has_attack_pattern',INT64,false,'cwe_primary',STRING,false);
CALL db.createVertexLabel('Vendor','id','id',STRING,false,'name',STRING,false,'n_product',INT64,false);
CALL db.createVertexLabel('Product','id','id',STRING,false,'name',STRING,false,'display_name',STRING,false,'vendor_id',STRING,false,'platform',STRING,false);
CALL db.createVertexLabel('Version','id','id',STRING,false,'product_id',STRING,false,'value',STRING,false,'sort_key',STRING,false);
CALL db.createVertexLabel('WeaknessType','id','id',STRING,false,'name',STRING,false,'name_zh',STRING,false,'abstraction',STRING,false,'status',STRING,false,'description',STRING,false,'n_cve',INT64,false,'depth',INT64,false);
CALL db.createVertexLabel('AttackPattern','id','id',STRING,false,'name',STRING,false,'name_zh',STRING,false,'severity',STRING,false,'likelihood',STRING,false,'abstraction',STRING,false,'description',STRING,false);
CALL db.createVertexLabel('Reference','id','id',STRING,false,'url',STRING,false,'domain',STRING,false,'tags',STRING,false);
CALL db.createVertexLabel('Severity','id','id',STRING,false,'name',STRING,false,'name_zh',STRING,false,'min_score',DOUBLE,false,'max_score',DOUBLE,false);

CALL db.createEdgeLabel('AFFECTS',[['Vulnerability','Product']]);
CALL db.createEdgeLabel('AFFECTS_VERSION',[['Vulnerability','Version']]);
CALL db.createEdgeLabel('BELONGS_TO',[['Product','Vendor']]);
CALL db.createEdgeLabel('HAS_VERSION',[['Product','Version']]);
CALL db.createEdgeLabel('HAS_SEVERITY',[['Vulnerability','Severity']]);
CALL db.createEdgeLabel('HAS_WEAKNESS',[['Vulnerability','WeaknessType']]);
CALL db.createEdgeLabel('REFERENCES',[['Vulnerability','Reference']]);
CALL db.createEdgeLabel('IMPLEMENTS',[['AttackPattern','WeaknessType']]);
CALL db.createEdgeLabel('CHILD_OF',[['WeaknessType','WeaknessType']]);
CALL db.createEdgeLabel('CAN_PRECEDE',[['WeaknessType','WeaknessType']]);
CALL db.createEdgeLabel('PEER_OF',[['WeaknessType','WeaknessType']]);
CALL db.createEdgeLabel('CAN_ALSO_BE',[['WeaknessType','WeaknessType']]);
CALL db.createEdgeLabel('REQUIRES',[['WeaknessType','WeaknessType']]);
