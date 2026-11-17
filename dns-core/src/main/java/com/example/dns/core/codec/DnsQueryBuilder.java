/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.core.codec;

import com.example.dns.api.RecordType;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.Record;
import org.xbill.DNS.Type;

/**
 * 递归查询报文构造：CNAME 重写需要向上游补全目标的 A/AAAA，
 * 上游转发器只接受原始报文，因此这里按目标域名重新生成一条标准查询。
 */
public final class DnsQueryBuilder {

    private DnsQueryBuilder() {
    }

    /** 构造 RD=1 的查询报文；域名自动补全根点，类型取枚举编码。 */
    public static byte[] build(String qname, RecordType qtype) {
        try {
            String absolute = qname.endsWith(".") ? qname : qname + ".";
            int type = Type.value(qtype.name());
            if (type < 0) {
                throw new IllegalArgumentException("不支持的查询类型: " + qtype);
            }
            Record question = Record.newRecord(Name.fromConstantString(absolute),
                    type, DClass.IN);
            return Message.newQuery(question).toWire();
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "无法构造查询报文: " + qname + " " + qtype, e);
        }
    }
}