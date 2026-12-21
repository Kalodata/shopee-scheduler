#!/bin/bash
# 使用 ESS 滚动升级功能进行零停机更新（在现有实例上执行脚本）
# 用法: ./update-app.sh <scaling_group_id> <oss_bucket> <oss_region> <profile> [batch_number] [service_name] [release_prefix] [config_key]

set -e

SCALING_GROUP_ID="$1"
OSS_BUCKET="$2"
OSS_REGION="$3"
PROFILE="$4"
BATCH_NUMBER="${5:-4}"  # 默认分 4 批（每批 25%）
SERVICE_NAME="${6:-shopee-base}"
RELEASE_PREFIX="${7:-shopee-base-releases}"
CONFIG_KEY="${8:-shopee-base-config/prod.env}"
RELEASE_VERSION="${9:-}"

if [ -z "$SCALING_GROUP_ID" ] || [ -z "$OSS_BUCKET" ] || [ -z "$OSS_REGION" ] || [ -z "$PROFILE" ]; then
    echo "错误: 缺少必需参数"
    echo "用法: $0 <scaling_group_id> <oss_bucket> <oss_region> <profile> [batch_number] [service_name] [release_prefix]"
    exit 1
fi

echo "=========================================="
echo "使用 ESS 滚动升级进行零停机更新"
echo "=========================================="
echo "伸缩组ID: $SCALING_GROUP_ID"
echo "OSS Bucket: $OSS_BUCKET"
echo "OSS Prefix: $RELEASE_PREFIX"
echo "OSS Region: $OSS_REGION"
echo "服务名称: $SERVICE_NAME"
echo "批次数量: $BATCH_NUMBER"
echo ""

# 查询实例数量（不限制状态，后续交给 OOS 控制）
echo "查询伸缩组内的实例..."
INSTANCES_RESPONSE=$(aliyun ess DescribeScalingInstances --profile "$PROFILE" \
  --ScalingGroupId "$SCALING_GROUP_ID" \
  --RegionId "$OSS_REGION" \
  --force 2>&1)

INSTANCE_COUNT=$(echo "$INSTANCES_RESPONSE" | jq -r '.ScalingInstances.ScalingInstance | if type=="array" then length else 0 end // 0' 2>/dev/null || echo "0")
# 兼容只返回单个对象的情况
if [ "$INSTANCE_COUNT" -eq 0 ]; then
  SINGLE_ID=$(echo "$INSTANCES_RESPONSE" | jq -r '.ScalingInstances.ScalingInstance.InstanceId // empty' 2>/dev/null || echo "")
  if [ -n "$SINGLE_ID" ] && [ "$SINGLE_ID" != "null" ]; then
    INSTANCE_COUNT=1
  fi
fi

if [ "$INSTANCE_COUNT" -eq 0 ]; then
    echo "错误: 伸缩组内未找到实例，未执行部署。"
    exit 1
fi

# 打印状态分布
echo "找到 $INSTANCE_COUNT 个实例，状态分布："
echo "$INSTANCES_RESPONSE" | jq -r '.ScalingInstances.ScalingInstance | if type=="array" then .[] else . end | "\(.InstanceId)\t\(.LifecycleState)"' 2>/dev/null || true
echo "将分 $BATCH_NUMBER 批执行更新"
echo ""

#############################
# 构建更新脚本（在实例上执行）
# 参考 user_data_example.sh 的逻辑，但用于更新现有实例
#############################
UPDATE_SCRIPT=$(cat <<SCRIPT_EOF
#!/bin/bash
set -e

OSS_BUCKET="$OSS_BUCKET"
OSS_REGION="$OSS_REGION"
OSS_ENDPOINT="${OSS_REGION}.aliyuncs.com"
RELEASE_PREFIX="$RELEASE_PREFIX"
SERVICE_NAME="$SERVICE_NAME"
CONFIG_KEY="$CONFIG_KEY"
RELEASE_VERSION="$RELEASE_VERSION"
APP_DIR="/var/app"
CURRENT_DIR="\${APP_DIR}/current"
DEPLOY_DIR="\${CURRENT_DIR}/deploy"

LOG_FILE="/var/log/app-update.log"
# 确保日志目录存在，若失败则回退到 /tmp
LOG_DIR="\$(dirname "\$LOG_FILE")"
if ! mkdir -p "\$LOG_DIR" >/dev/null 2>&1; then
  LOG_FILE="/tmp/app-update.log"
  mkdir -p "\$(dirname "\$LOG_FILE")" >/dev/null 2>&1 || true
fi

log() {
    # 若 LOG_FILE 为空则回退
    if [ -z "\$LOG_FILE" ]; then
      LOG_FILE="/tmp/app-update.log"
    fi
    echo "[\$(date '+%Y-%m-%d %H:%M:%S')] \$1" | tee -a "\$LOG_FILE"
}

log "开始更新应用..."
log "OSS Bucket: \$OSS_BUCKET"
log "OSS Prefix: \$RELEASE_PREFIX"
log "OSS Region: \$OSS_REGION"
log "服务名称: \$SERVICE_NAME"

# 检查 ossutil
if ! command -v ossutil >/dev/null 2>&1; then
    log "安装 ossutil..."
    cd /tmp
    wget -q https://gosspublic.alicdn.com/ossutil/v2/2.2.0/ossutil-2.2.0-linux-amd64.zip
    unzip -q ossutil-2.2.0-linux-amd64.zip
    cd ossutil-2.2.0-linux-amd64
    chmod 755 ossutil
    mv ossutil /usr/local/bin/
    log "[OK] ossutil 安装完成"
fi

# 确保目录存在
mkdir -p "\${CURRENT_DIR}"

# CI 传入本次提交版本，避免不同批次读到不同的 latest.txt。
if [ -n "\${RELEASE_VERSION}" ]; then
    LATEST_VERSION="\${RELEASE_VERSION}"
else
LATEST_FILE="/tmp/latest.txt"
log "下载 latest.txt..."
ossutil cp "oss://\${OSS_BUCKET}/\${RELEASE_PREFIX}/latest.txt" "\${LATEST_FILE}" --force || {
    log "[ERROR] 无法下载 latest.txt"
    exit 1
}

LATEST_VERSION=\$(cat "\${LATEST_FILE}" | tr -d '\n' | tr -d '\r')
rm -f "\${LATEST_FILE}"
fi
if ! [[ "\${LATEST_VERSION}" =~ ^[0-9a-f]{40}$ ]]; then
    log "[ERROR] 发布版本必须是完整 Git SHA"
    exit 1
fi
log "最新版本: \${LATEST_VERSION}"

# 下载代码包
CODE_FILE="/tmp/\${LATEST_VERSION}.tar.gz"
log "下载代码包: \${LATEST_VERSION}.tar.gz..."
ossutil cp "oss://\${OSS_BUCKET}/\${RELEASE_PREFIX}/\${LATEST_VERSION}.tar.gz" "\${CODE_FILE}" --force || {
    log "[ERROR] 无法下载代码包"
    exit 1
}

# 解压新代码到临时目录
TEMP_DIR="/tmp/app-update-\${LATEST_VERSION}"
log "解压代码到临时目录: \${TEMP_DIR}"
mkdir -p "\${TEMP_DIR}"
tar -xzf "\${CODE_FILE}" -C "\${TEMP_DIR}"
rm -f "\${CODE_FILE}"
log "代码解压完成"

# 快速替换代码目录
log "替换代码目录"
rm -rf "\${CURRENT_DIR}.old" 2>/dev/null || true
if [ -d "\${CURRENT_DIR}" ]; then
    mv "\${CURRENT_DIR}" "\${CURRENT_DIR}.old"
fi
mv "\${TEMP_DIR}" "\${CURRENT_DIR}"
log "代码替换完成"

# 更新 systemd 服务文件（如果有变化）
if [ -f "\${DEPLOY_DIR}/${SERVICE_NAME}.service.template" ]; then
    log "更新 systemd 服务文件..."
    cp "\${DEPLOY_DIR}/${SERVICE_NAME}.service.template" /etc/systemd/system/\${SERVICE_NAME}.service
    systemctl daemon-reload
    log "[OK] 服务文件已更新"
fi

# 安装依赖（如果脚本存在）
if [ -f "\${DEPLOY_DIR}/install_dependencies.sh" ]; then
    log "安装 Python 依赖..."
    chmod +x "\${DEPLOY_DIR}/install_dependencies.sh"
    "\${DEPLOY_DIR}/install_dependencies.sh" "\${CURRENT_DIR}" || {
        log "[ERROR] 依赖安装失败"
        exit 1
    }
    log "[OK] 依赖安装完成"
else
    log "[WARN] install_dependencies.sh 不存在，跳过依赖安装"
fi

# 生产环境变量在代码目录外。OSS 对象地址固定，覆盖上传后，这次滚动更新会重新拉下来。
log "同步 /var/app/.env"
ossutil cp "oss://\${OSS_BUCKET}/\${CONFIG_KEY}" /var/app/.env --force || {
    log "[ERROR] 无法下载生产环境变量"
    exit 1
}
# Windows 上传的 prod.env 可能带 CRLF，source 会报 $'\\r': command not found（exit 127）
sed -i 's/\r$//' /var/app/.env
chmod 600 /var/app/.env
log "[OK] 环境变量已更新"

# 同一台机器上如果还留着旧项目的 apihub，会占用 8000
if systemctl list-unit-files --type=service 2>/dev/null | grep -q '^apihub\.service'; then
    log "停止旧服务 apihub"
    systemctl disable --now apihub >/dev/null 2>&1 || true
fi

# 环境变量随每次部署重新渲染，必须完整重启（reload/SIGHUP 只重载代码，不会重读环境变量）
log "重启服务: systemctl restart \${SERVICE_NAME}"
systemctl enable "\${SERVICE_NAME}"
systemctl restart "\${SERVICE_NAME}"

# 等待服务启动
sleep 5

# 检查服务状态
if systemctl is-active --quiet "\${SERVICE_NAME}"; then
    log "服务启动成功"

    # ALB 后端端口固定为 8000；环境文件由 systemd 读取，不作为 Shell 执行。
    HEALTH_PORT=8000
    log "检查服务健康状态: http://127.0.0.1:\${HEALTH_PORT}/health"
    for i in {1..12}; do
        sleep 2
        if ! systemctl is-active --quiet "\${SERVICE_NAME}"; then
            log "错误: 服务已退出"
            exit 1
        fi
        if command -v curl >/dev/null 2>&1 && curl -fsS --max-time 5 "http://127.0.0.1:\${HEALTH_PORT}/health" >/dev/null; then
            log "健康检查通过: /health"
            break
        fi
        if [ \$i -eq 12 ]; then
            log "错误: /health 持续失败，本批部署失败"
            exit 1
        fi
    done

    log "应用更新成功！"
    systemctl status "\${SERVICE_NAME}" --no-pager -l || true
else
    log "错误: 服务启动失败"
    log "查看服务状态: systemctl status \${SERVICE_NAME}"
    systemctl status "\${SERVICE_NAME}" --no-pager -l || true
    log "查看服务日志: journalctl -u \${SERVICE_NAME} -n 50"
    journalctl -u "\${SERVICE_NAME}" --no-pager -n 50 || true
    exit 1
fi
SCRIPT_EOF
)

# 将脚本内容转义为 JSON 字符串
ESCAPED_SCRIPT=$(echo "$UPDATE_SCRIPT" | jq -Rs .)

# 构建 OOS 执行参数
OOS_PARAMS=$(cat <<EOF
{
  "invokeType": "invoke",
  "commandType": "RunShellScript",
  "invokeScript": $ESCAPED_SCRIPT,
  "lifecycleState": ["InService","Protected"],
  "scalingGroupId": "$SCALING_GROUP_ID",
  "batchNumber": $BATCH_NUMBER,
  "batchPauseOption": "Automatic"
}
EOF
)

echo "启动 ESS 滚动升级任务..."
echo "使用 OOS 模板: ACS-ESS-RollingUpdateByRunCommandInScalingGroup"
echo ""

# 调用 OOS 执行滚动升级
EXECUTION_RESPONSE=$(aliyun oos StartExecution --profile "$PROFILE" \
  --RegionId "$OSS_REGION" \
  --TemplateName "ACS-ESS-RollingUpdateByRunCommandInScalingGroup" \
  --Parameters "$OOS_PARAMS" \
  --Description "Update application from OSS bucket $OSS_BUCKET" \
  --force 2>&1)

EXECUTION_EXIT_CODE=$?

if [ $EXECUTION_EXIT_CODE -ne 0 ]; then
    echo "错误: 启动滚动升级任务失败"
    echo "响应: $EXECUTION_RESPONSE"
    exit 1
fi

# 提取执行ID
EXECUTION_ID=$(echo "$EXECUTION_RESPONSE" | jq -r '.Execution.ExecutionId // empty' 2>/dev/null || echo "")

if [ -z "$EXECUTION_ID" ] || [ "$EXECUTION_ID" == "null" ]; then
    echo "错误: 无法获取执行ID"
    echo "响应: $EXECUTION_RESPONSE"
    exit 1
fi

echo "✅ 滚动升级任务已启动"
echo "执行ID: $EXECUTION_ID"
echo ""
echo "ESS 将自动处理："
echo "  - 分批执行（每批至少 1 个实例）"
echo "  - 将正在更新的实例转为'备用中'状态（负载均衡权重置零，不接收流量）"
echo "  - 在现有实例上执行更新脚本"
echo "  - 更新完成后恢复'服务中'状态"
echo ""

# 等待执行完成
echo "等待滚动升级任务完成..."
echo "最大等待时间: 30 分钟"
echo ""

MAX_ATTEMPTS=240  # 正常查询间隔 15 秒，最多约 60 分钟
INITIAL_INTERVAL=15
MAX_INTERVAL=30
CURRENT_INTERVAL=$INITIAL_INTERVAL
CONSECUTIVE_ERRORS=0
MAX_CONSECUTIVE_ERRORS=5
CLEANED_UP=0
LAST_STATUS_RESPONSE=""
LAST_STATUS=""

cleanup_on_failure() {
    echo "开始异常清理：恢复扩缩流程、转出备用实例（如有）"
    CLEANED_UP=1

    # 恢复扩缩流程（一次调用恢复所有）
    echo "恢复伸缩组流程..."
    aliyun ess ResumeProcesses --profile "$PROFILE" --RegionId "$OSS_REGION" \
      --ScalingGroupId "$SCALING_GROUP_ID" \
      --Process.1 "ScaleIn" \
      --Process.2 "ScaleOut" \
      --Process.3 "HealthCheck" \
      --Process.4 "AlarmNotification" \
      --Process.5 "ScheduledAction" \
      --force 2>&1 && echo "✅ 所有流程恢复完成" || echo "⚠️ 流程恢复失败"

    # 转出备用实例（Standby -> InService）
    STANDBY_IDS=$(aliyun ess DescribeScalingInstances --profile "$PROFILE" --RegionId "$OSS_REGION" \
      --ScalingGroupId "$SCALING_GROUP_ID" --force 2>/dev/null | \
      jq -r '.ScalingInstances.ScalingInstance | if type=="array" then .[] else . end | select(.LifecycleState=="Standby") | .InstanceId' 2>/dev/null | grep -v '^$')

    if [ -n "$STANDBY_IDS" ]; then
      echo "检测到备用实例，尝试转出备用："
      echo "$STANDBY_IDS"
      idx=1
      EXIT_ARGS=()
      while IFS= read -r iid; do
        [ -z "$iid" ] && continue
        EXIT_ARGS+=(--InstanceId.$idx "$iid")
        idx=$((idx+1))
      done <<< "$STANDBY_IDS"

      if [ ${#EXIT_ARGS[@]} -gt 0 ]; then
        # 添加重试逻辑处理 ResourceInConfiguring.BackendServer 错误
        MAX_EXIT_RETRIES=18
        EXIT_RETRY_INTERVAL=10
        EXIT_SUCCESS=0

        for retry in $(seq 1 $MAX_EXIT_RETRIES); do
          echo "尝试转出备用实例 (尝试 $retry/$MAX_EXIT_RETRIES)..."
          EXIT_RESPONSE=$(aliyun ess ExitStandby --profile "$PROFILE" --RegionId "$OSS_REGION" \
            --ScalingGroupId "$SCALING_GROUP_ID" "${EXIT_ARGS[@]}" --force 2>&1)
          EXIT_CODE=$?

          if [ $EXIT_CODE -eq 0 ]; then
            echo "✅ 备用实例已转出"
            EXIT_SUCCESS=1
            break
          else
            # 检查是否为 ResourceInConfiguring 错误
            if echo "$EXIT_RESPONSE" | grep -q "ResourceInConfiguring.BackendServer"; then
              echo "⏳ 实例后端服务器正在配置中，等待 ${EXIT_RETRY_INTERVAL} 秒后重试..."
              if [ $retry -lt $MAX_EXIT_RETRIES ]; then
                sleep $EXIT_RETRY_INTERVAL
              fi
            else
              # 其他错误，直接退出重试
              echo "⚠️  转出备用实例失败（非配置中错误）:"
              echo "$EXIT_RESPONSE"
              break
            fi
          fi
        done

        if [ $EXIT_SUCCESS -eq 0 ]; then
          echo "⚠️  转出备用实例失败（已重试 $MAX_EXIT_RETRIES 次）"
        fi
      fi
    else
      echo "未检测到备用实例"
    fi
}

on_exit() {
    EXIT_CODE=$?
    if [ $EXIT_CODE -ne 0 ] && [ $CLEANED_UP -eq 0 ]; then
        cleanup_on_failure
    fi
    if [ $EXIT_CODE -ne 0 ] && [ -n "$LAST_STATUS_RESPONSE" ]; then
        echo ""
        echo "最近一次状态响应（用于排查）:"
        echo "$LAST_STATUS_RESPONSE"
    fi
}

trap on_exit EXIT INT TERM

# 等待OOS任务初始化
echo "等待OOS任务初始化..."
sleep 5

for i in $(seq 1 $MAX_ATTEMPTS); do
    # 查询执行状态（临时禁用 set -e，手动处理错误）
    set +e
    STATUS_RESPONSE=$(aliyun oos ListExecutions --profile "$PROFILE" \
      --RegionId "$OSS_REGION" \
      --ExecutionId "$EXECUTION_ID" \
      --endpoint "oos.$OSS_REGION.aliyuncs.com" \
      --force 2>&1)

    QUERY_EXIT_CODE=$?
    set -e

    if [ $QUERY_EXIT_CODE -ne 0 ]; then
        CONSECUTIVE_ERRORS=$((CONSECUTIVE_ERRORS + 1))
        echo "警告: 查询状态失败 (尝试 $i/$MAX_ATTEMPTS, 连续错误: $CONSECUTIVE_ERRORS/$MAX_CONSECUTIVE_ERRORS)"
        echo "查询响应: $STATUS_RESPONSE"

        if [ $CONSECUTIVE_ERRORS -ge $MAX_CONSECUTIVE_ERRORS ]; then
            echo "错误: 连续 $MAX_CONSECUTIVE_ERRORS 次查询失败，停止重试"
            echo "请手动查看执行状态: https://oos.console.aliyun.com/$OSS_REGION/execution/detail/$EXECUTION_ID"
            exit 1
        fi

        CURRENT_INTERVAL=$((CURRENT_INTERVAL * 2))
        if [ $CURRENT_INTERVAL -gt $MAX_INTERVAL ]; then
            CURRENT_INTERVAL=$MAX_INTERVAL
        fi
        sleep $CURRENT_INTERVAL
        continue
    fi

    CONSECUTIVE_ERRORS=0

    # 解析状态
    LAST_STATUS_RESPONSE="$STATUS_RESPONSE"
    STATUS=$(echo "$STATUS_RESPONSE" | jq -r '.Executions[0].Status // empty' 2>/dev/null || echo "")
    LAST_STATUS="$STATUS"

    if [ -z "$STATUS" ]; then
        echo "警告: 无法解析状态 (尝试 $i/$MAX_ATTEMPTS)"
        continue
    fi

    echo "[$i/$MAX_ATTEMPTS] 执行状态: $STATUS"

    # 检查最终状态
    case "$STATUS" in
        "Success")
            echo ""
            echo "✅ 滚动升级成功！所有实例已更新到最新版本"
            echo "执行详情: https://oos.console.aliyun.com/$OSS_REGION/execution/detail/$EXECUTION_ID"
            CLEANED_UP=1  # 标记为已清理，避免on_exit重复执行
            exit 0
            ;;
        "Failed"|"Cancelled")
            echo ""
            echo "❌ 滚动升级失败: $STATUS"
            echo "执行详情: https://oos.console.aliyun.com/$OSS_REGION/execution/detail/$EXECUTION_ID"
            echo "状态响应: $STATUS_RESPONSE"
            cleanup_on_failure
            exit 1
            ;;
        "Running"|"Waiting")
            # 继续等待
            if [ $i -lt 10 ]; then
                CURRENT_INTERVAL=$INITIAL_INTERVAL
            fi
            sleep $CURRENT_INTERVAL
            ;;
        *)
            echo "未知状态: $STATUS，继续等待..."
            sleep $CURRENT_INTERVAL
            ;;
    esac
done

echo ""
echo "⏱️  滚动升级超时（已等待 $((MAX_ATTEMPTS * CURRENT_INTERVAL / 60)) 分钟）"
echo "执行详情: https://oos.console.aliyun.com/$OSS_REGION/execution/detail/$EXECUTION_ID"
if [ -n "$LAST_STATUS_RESPONSE" ]; then
  echo "最后一次状态响应:"
  echo "$LAST_STATUS_RESPONSE"
fi
cleanup_on_failure
exit 1
