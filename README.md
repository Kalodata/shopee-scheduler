# shopee-scheduler

部署到阿里云吉隆坡（`ap-southeast-3`）`shopee-base` 伸缩组环境的调度服务项目。

## 阿里云资源映射
- 伸缩组：`asg-8ps2dl6w7059357s1hqe`
- 发布通道：`oss://apihub-cicd-my/shopee-base-releases/`
- 配置文件：`oss://apihub-cicd-my/shopee-base-config/prod.env`
- 服务端口：`8000`（systemd 服务名：`shopee-base`）
- 公网 ALB：`http://alb-4gdbpn8lk447m1o4pl.ap-southeast-3.alb.aliyuncsslbintl.com`

## GitHub Secrets 配置
在仓库 `Settings -> Secrets and variables -> Actions` 添加：
- `ALIYUN_ACCESS_KEY_ID`
- `ALIYUN_ACCESS_KEY_SECRET`

## 首次初始化
1. 上传 `prod.env` 到 `oss://apihub-cicd-my/shopee-base-config/prod.env`
2. 推送代码到 `main` 分支
3. 在 GitHub Actions 手动触发一次 `Deploy to Aliyun` 并核对上传前缀为 `shopee-base-releases/`
4. 验证 `curl -i http://alb-4gdbpn8lk447m1o4pl.ap-southeast-3.alb.aliyuncsslbintl.com/health`
