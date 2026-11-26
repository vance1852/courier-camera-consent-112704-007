# 设备资料

devices.json 是端点及设备能力，policy.json 是现场已有合同，observations.ndjson 每行是一条合成原始记录。seq 连续递增表示回放顺序，独立于实际发生时间。device 表示事件来源，kind 是类型，refs 是先前观测的序号。

回放端只在回环地址侦听。GET /devices 返回设备表。GET /observations?after=0&limit=16 返回游标之后的记录。POST /intents 以 JSON 接收 device、id 和 action。202 表示回放通道收到命令，实际设备动作以原始观测为依据。

switch 从相应 boot 开始按有效 tick 宣告遮挡硬开关，zone 为独立场所证据。每个 range 是左闭右开的帧区间，只有独立段允许单独验完整性。由于是合成字节，segment 中的 payload_hex 与公开摘要可直接独立验收。request 指定接收人和 Capture 争议，allow 与 revoke 均带案件和范围。part_sent 给出接收传输的序号，taken 才证实相应实际领取。不同案件共用媒体内容但授权分别办理。 proof_range 证明指定启动期的开关与场所记录已连续覆盖该范围，读到单独切换事件不足以证明期间没有其他切换。独立块的原始字节也保存于 chunks。
