import re
from pathlib import Path
from docx import Document


DOC_PATH = Path("_edit_v3_current.docx")
DISCOVER_PATH = Path("bin/mcp-aws-manager.js")
GATEWAY_PATH = Path("bin/lib/mcp-server-core.js")

SERVICE_CLI_MAP = {
    "autoScaling": "autoscaling",
    "cloudwatchlogs": "logs",
    "costexplorer": "ce",
    "sfn": "stepfunctions",
    "s3": "s3api",
}

SPECIAL_CMD_MAP = {
    "ListWebACLs": "list-web-acls",
}

DISCOVER_TOOLS = [
    "discover.aws_inventory_basic",
    "discover.aws_inventory_advanced",
    "discover.aws_inventory_summary",
    "discover.aws_inventory_detail",
]

SPECIFIC_CLI_TO_TOOLS = {
    "aws bedrock list-provisioned-model-throughputs": ["discover.list_bedrock_endpoints"],
    "aws cloudwatch get-metric-data": ["discover.list_bedrock_endpoints"],
    "aws sagemaker list-endpoints": ["discover.list_sagemaker_endpoints"],
    "aws ec2 start-instances": ["mutate.ec2_start_instances", "mutate.ec2_rollback_last_change"],
    "aws ec2 stop-instances": ["mutate.ec2_stop_instances", "mutate.ec2_rollback_last_change"],
    "aws ec2 reboot-instances": ["mutate.ec2_reboot_instances"],
    "aws ec2 describe-iam-instance-profile-associations": ["mutate.ec2_apply_instance_profile"],
    "aws ec2 associate-iam-instance-profile": ["mutate.ec2_apply_instance_profile"],
    "aws ec2 replace-iam-instance-profile-association": ["mutate.ec2_apply_instance_profile"],
    "aws ecs describe-services": ["mutate.ecs_update_service_desired_count"],
    "aws ecs update-service": ["mutate.ecs_update_service_desired_count"],
    "aws autoscaling describe-auto-scaling-groups": ["mutate.asg_set_desired_capacity"],
    "aws autoscaling set-desired-capacity": ["mutate.asg_set_desired_capacity"],
    "aws rds start-db-instance": ["mutate.rds_start_instances"],
    "aws rds stop-db-instance": ["mutate.rds_stop_instances"],
    "aws rds reboot-db-instance": ["mutate.rds_reboot_instances"],
    "aws eks describe-nodegroup": ["mutate.eks_update_nodegroup_scaling"],
    "aws eks update-nodegroup-config": ["mutate.eks_update_nodegroup_scaling"],
}


def remove_paragraph(paragraph):
    parent = paragraph._element.getparent()
    parent.remove(paragraph._element)


def remove_table(table):
    parent = table._element.getparent()
    parent.remove(table._element)


def to_cli(service: str, cmd_class: str) -> str:
    base = cmd_class[:-7] if cmd_class.endswith("Command") else cmd_class
    if base in SPECIAL_CMD_MAP:
        cmd = SPECIAL_CMD_MAP[base]
    else:
        s1 = re.sub(r"(.)([A-Z][a-z]+)", r"\1-\2", base)
        s2 = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s1)
        cmd = s2.lower()
    svc = SERVICE_CLI_MAP.get(service, service).lower()
    return f"aws {svc} {cmd}"


def extract_commands(path: Path):
    text = path.read_text(encoding="utf-8", errors="ignore")
    pattern = re.compile(r"new\s+([A-Za-z0-9_$.]+Command)\s*\(")
    commands = set()
    for full in pattern.findall(text):
        service, cmd_class = full.split(".", 1)
        commands.add(to_cli(service, cmd_class))
    return commands


def infer_purpose(cli: str) -> str:
    parts = cli.split()
    if len(parts) < 3:
        return "운영 워크플로우 실행에 필요한 조회/조치"
    service = parts[1]
    action = parts[2]
    if action.startswith("list-"):
        return f"{service} 리소스 목록 조회"
    if action.startswith("describe-"):
        return f"{service} 리소스 상세/상태 조회"
    if action.startswith("get-"):
        return f"{service} 세부 지표/데이터 조회"
    if action.startswith("batch-get-"):
        return f"{service} 배치 상세 조회"
    if action.startswith("start-"):
        return f"{service} 리소스 시작 조치"
    if action.startswith("stop-"):
        return f"{service} 리소스 중지 조치"
    if action.startswith("reboot-"):
        return f"{service} 리소스 재부팅 조치"
    if action.startswith("update-"):
        return f"{service} 설정/용량 업데이트 조치"
    if action.startswith("set-"):
        return f"{service} 용량/설정 지정 조치"
    if action.startswith("associate-"):
        return f"{service} 연계 리소스 연결 조치"
    if action.startswith("replace-"):
        return f"{service} 연계 리소스 교체 조치"
    if action.startswith("send-"):
        return f"{service} 원격 명령 실행 조치"
    return f"{service} 운영 데이터 조회/조치"


def tool_mapping(cli: str, discover_cli_set: set[str]) -> str:
    tools = []
    if cli in discover_cli_set:
        tools.extend(DISCOVER_TOOLS)
    if cli in SPECIFIC_CLI_TO_TOOLS:
        tools.extend(SPECIFIC_CLI_TO_TOOLS[cli])
    # unique while preserving order
    seen = set()
    uniq = []
    for t in tools:
        if t in seen:
            continue
        seen.add(t)
        uniq.append(t)
    if not uniq:
        return "-"
    return " / ".join(uniq)


def cleanup_existing(doc: Document):
    for p in list(doc.paragraphs):
        t = p.text.strip()
        if t.startswith("6.3 AWS CLI 명령어 목적-도구 매핑표"):
            remove_paragraph(p)
        if t.startswith("아래 표는 각 AWS CLI 명령어별로"):
            remove_paragraph(p)
    for t in list(doc.tables):
        if not t.rows:
            continue
        h = [c.text.strip() for c in t.rows[0].cells]
        if len(h) >= 3 and h[0] == "AWS CLI 명령어" and h[1] == "명령어 목적":
            remove_table(t)


def find_cli_full_table(doc: Document):
    for t in doc.tables:
        if not t.rows:
            continue
        h = [c.text.strip() for c in t.rows[0].cells]
        if len(h) >= 3 and h[0] == "AWS CLI 명령어" and h[1] == "AWS SDK Command":
            return t
    raise RuntimeError("6.2 AWS CLI 전체 목록 표를 찾지 못했습니다.")


def main():
    doc = Document(str(DOC_PATH))
    cleanup_existing(doc)

    discover_cli_set = extract_commands(DISCOVER_PATH)
    gateway_cli_set = extract_commands(GATEWAY_PATH)
    all_cli = sorted(discover_cli_set | gateway_cli_set)

    anchor_table = find_cli_full_table(doc)

    heading = doc.add_paragraph("6.3 AWS CLI 명령어 목적-도구 매핑표 (전수)")
    note = doc.add_paragraph(
        "아래 표는 각 AWS CLI 명령어별로 목적과 해당 MCP 도구(operationId)를 함께 정리한 전수 목록입니다."
    )
    table = doc.add_table(rows=1, cols=3)
    table.rows[0].cells[0].text = "AWS CLI 명령어"
    table.rows[0].cells[1].text = "명령어 목적"
    table.rows[0].cells[2].text = "해당 MCP 도구(operationId)"

    for cli in all_cli:
        row = table.add_row().cells
        row[0].text = cli
        row[1].text = infer_purpose(cli)
        row[2].text = tool_mapping(cli, discover_cli_set)

    # move after 6.2 table
    anchor = anchor_table._tbl
    heading_el = heading._p
    note_el = note._p
    table_el = table._tbl
    anchor.addnext(heading_el)
    heading_el.addnext(note_el)
    note_el.addnext(table_el)

    doc.save(str(DOC_PATH))
    print(f"ok: {len(all_cli)} rows")


if __name__ == "__main__":
    main()
