<template>
  <el-form label-width="150px" label-position="left" class="tab-form" @submit.prevent>
    <el-form-item label="递归解析">
      <el-switch v-model="protocol.recursionEnabled" />
      <span class="time-hint">关闭后仅响应本地 Zone 权威解析，外部域名查询返回 REFUSED（RA=0）</span>
    </el-form-item>
    <el-form-item v-if="complianceEnabled" label="递归 ACL">
      <el-input v-model="protocol.allowRecursionText" type="textarea" :rows="3"
                placeholder="192.168.0.0/16&#10;10.0.0.0/8&#10;127.0.0.0/8" />
      <div class="time-hint">
        等保二级开启时仅允许这些来源递归；留空=全部拒绝（未授权即拒绝）。每行一个 CIDR，也支持逗号分隔。
      </div>
    </el-form-item>
    <el-form-item label="UDP-DNS">
      <el-switch v-model="protocol.udpEnabled" />
      <span class="protocol-port">端口</span>
      <el-input-number v-model="protocol.udpPort" :min="1" :max="65535"
                       controls-position="right" :disabled="!protocol.udpEnabled" class="port-input" />
    </el-form-item>
    <el-form-item label="TCP-DNS">
      <el-switch v-model="protocol.tcpEnabled" />
      <span class="protocol-port">端口</span>
      <el-input-number v-model="protocol.tcpPort" :min="1" :max="65535"
                       controls-position="right" :disabled="!protocol.tcpEnabled" class="port-input" />
    </el-form-item>
    <el-form-item label="YiANLink">
      <el-switch v-model="protocol.yianLinkEnabled" />
      <span class="time-hint">YiAN-Link 私有传输（AES-256-GCM + PSK，无需证书）</span>
    </el-form-item>
    <template v-if="protocol.yianLinkEnabled">
      <el-form-item label="YiANLink 端口">
        <el-input-number v-model="protocol.yianLinkPort" :min="1" :max="65535"
                         controls-position="right" class="port-input" />
      </el-form-item>
      <el-form-item label="预共享密钥">
        <div class="psk-row">
          <el-input v-model="protocol.yianLinkPsk" type="password" show-password
                    placeholder="256 位 Base64（32 字节）" class="system-input" />
          <el-button size="small" @click="emit('generate-psk')">随机生成</el-button>
        </div>
        <div class="time-hint psk-hint">客户端需配置同一密钥；保存后需重启服务才会建立监听</div>
      </el-form-item>
    </template>
    <el-form-item label="加密DNS">
      <el-switch v-model="protocol.secureEnabled" />
      <span class="time-hint">DoT / DoH / DoQ（需提供证书与私钥）</span>
    </el-form-item>
    <template v-if="protocol.secureEnabled">
      <el-form-item label="服务域名">
        <el-input v-model="protocol.hostname" placeholder="dns.example.com（可选，用于证书匹配）" />
      </el-form-item>
      <el-form-item label="DoT 端口">
        <el-input-number v-model="protocol.dotPort" :min="1" :max="65535" controls-position="right" class="port-input" />
      </el-form-item>
      <el-form-item label="DoH 端口">
        <el-input-number v-model="protocol.dohPort" :min="1" :max="65535" controls-position="right" class="port-input" />
      </el-form-item>
      <el-form-item label="DoQ 端口">
        <el-input-number v-model="protocol.doqPort" :min="1" :max="65535" controls-position="right" class="port-input" />
      </el-form-item>
      <el-form-item label="最低 TLS 版本">
        <el-select v-model="protocol.minTlsVersion" class="time-select">
          <el-option label="TLS 1.3（默认，最高安全）" value="TLSv1.3" />
          <el-option label="TLS 1.2（老客户端过渡）" value="TLSv1.2" />
        </el-select>
        <span class="time-hint">作用于 DoT/DoH（默认 TLS 1.3，1.2 仅老客户端过渡）；DoT 不协商 ALPN；DoQ 固定 TLS 1.3</span>
      </el-form-item>
      <el-form-item label="证书位置">
        <el-input v-model="protocol.certFile" placeholder="TLS/fullchain.pem" />
      </el-form-item>
      <el-form-item label="私钥位置">
        <el-input v-model="protocol.keyFile" placeholder="TLS/privkey.pem" />
      </el-form-item>
    </template>
    <el-form-item>
      <el-button type="primary" :loading="saving" @click="emit('save')">保存配置</el-button>
      <el-button @click="emit('reset')">重置</el-button>
    </el-form-item>
    <div class="form-tip notes">
      协议开关与端口保存后立即重建监听；切换瞬间可能有短暂中断，失败时自动回滚到上一套配置。
      所有设置会写入配置文件，重启后自动沿用。若 UDP 与 TCP 均关闭将无法保存（至少启用一种）。
      YiANLink 监听仅在服务启动时装配，修改开关、端口或密钥后需重启服务生效。
    </div>
  </el-form>
</template>

<script setup>
const props = defineProps({
  protocol: { type: Object, required: true },
  saving: { type: Boolean, default: false },
  complianceEnabled: { type: Boolean, default: false }
})
const emit = defineEmits(['save', 'reset', 'generate-psk'])
</script>

<style scoped>
.tab-form {
  width: 100%;
  max-width: none;
}
.protocol-port {
  margin: 0 10px 0 18px;
  color: #64748b;
  font-size: 13px;
}
.port-input {
  width: 150px;
}
.psk-row {
  display: flex;
  align-items: center;
  gap: 10px;
  width: 100%;
}
.psk-hint {
  margin: 6px 0 0;
  color: #64748b;
  font-size: 12px;
}
.system-input {
  width: 420px;
}
.time-select {
  width: 180px;
}
.time-hint {
  margin-left: 10px;
  color: #64748b;
  font-size: 12px;
}
.form-tip {
  color: #94a3b8;
  font-size: 12px;
  line-height: 1.7;
}
.notes {
  padding-left: 150px;
}
</style>