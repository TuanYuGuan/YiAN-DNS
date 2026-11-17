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

package com.example.dns.upstream.routing;

import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * 域名分流匹配引擎：倒序后缀匹配树（Reverse Suffix Trie）。
 *
 * <p>匹配按「标签」倒序下降（不是字符串前缀），查询耗时 O(QNAME 标签数)，
 * 每级一次 HashMap O(1) 查找：<b>不使用任何正则，不使用 endsWith 遍历</b>，
 * 千万级 QPS 下 CPU 开销与规则数量无关。</p>
 *
 * <p>树结构示例（规则 {@code www.a.com} 与 {@code *.b.com}）：</p>
 * <pre>
 * root ─ com ─ a ─ www(exact=www.a.com 的规则)
 *            └ b(wildcard=*.b.com 的规则)
 * </pre>
 *
 * <p>匹配语义：</p>
 * <ul>
 *   <li>精确规则 {@code www.a.com}：仅 QNAME 全等时命中；</li>
 *   <li>通配规则 {@code *.b.com}：命中 b.com 的任意层级子域（a.b.com、x.y.b.com），
 *       不包含 b.com 本身（需要时再为 b.com 配一条精确规则）；</li>
 *   <li>优先级：精确 &gt; 更深的通配（a.x.b.com 优先命中 *.x.b.com 而非 *.b.com）。</li>
 * </ul>
 *
 * <p>线程模型（热更新零锁）：实例完全不可变，构建完成后经
 * {@code AtomicReference.set(...)} 原子发布；查询路径无锁、无同步块。
 * 重建由 {@code UpstreamForwarder.setDomainRouting} 在后台单线程执行，
 * 构建期间查询继续使用旧树，构建完成后下一次查询即刻切换。</p>
 */
public final class DomainMatcher {

    private final Node root;
    private final int ruleCount;

    private DomainMatcher(Node root, int ruleCount) {
        this.root = root;
        this.ruleCount = ruleCount;
    }

    /** 空匹配树：任何 QNAME 都未命中（构建失败/无规则时的安全回退）。 */
    public static DomainMatcher empty() {
        return new DomainMatcher(new Node(), 0);
    }

    /**
     * 构建不可变匹配树。构建失败（规则域名非法）时抛 IllegalArgumentException，
     * 调用方应保留旧树继续服务。
     *
     * @param rules 分流规则列表；空列表返回空树
     */
    public static DomainMatcher build(List<DomainRoutingRule> rules) {
        Node root = new Node();
        int count = 0;
        if (rules != null) {
            for (DomainRoutingRule rule : rules) {
                insert(root, rule);
                count++;
            }
        }
        return new DomainMatcher(root, count);
    }

    /**
     * 倒序标签匹配。约定入参为已规范化的 QNAME（小写、可带尾点）；
     * 内部对偶发大写做兜底转换（罕见路径，热路径零分配）。
     *
     * @return 命中的分流规则；未命中返回 null
     */
    public DomainRoutingRule match(String qname) {
        if (qname == null || qname.isEmpty()) {
            return null;
        }
        String name = qname;
        if (hasUpperCase(name)) {
            name = name.toLowerCase(Locale.ROOT);
        }
        Node node = root;
        DomainRoutingRule best = null;
        int end = name.length();
        if (end > 0 && name.charAt(end - 1) == '.') {
            end--;
        }
        while (end > 0) {
            // 下降前检查当前后缀节点是否挂有通配规则：QNAME 若还有剩余标签即为子域命中。
            // 越深检查越靠后，天然实现「最深（最具体）通配优先」。
            if (node.wildcard != null) {
                best = node.wildcard;
            }
            int dot = name.lastIndexOf('.', end - 1);
            int start = dot + 1;
            Node next = node.children.get(name.substring(start, end));
            if (next == null) {
                return best;
            }
            node = next;
            end = start - 1;
        }
        return node.exact != null ? node.exact : best;
    }

    /** 树中规则条数。 */
    public int ruleCount() {
        return ruleCount;
    }

    private static void insert(Node root, DomainRoutingRule rule) {
        String pattern = rule.domainPattern();
        boolean wildcard = pattern.startsWith("*.");
        String domain = wildcard ? pattern.substring(2) : pattern;
        if (domain.isEmpty() || !isValidHostname(domain)) {
            throw new IllegalArgumentException("非法域名规则: " + pattern);
        }
        if (wildcard && !domain.contains(".")) {
            throw new IllegalArgumentException("通配符规则必须包含合法父域: " + pattern);
        }
        // 倒序逐级定位目标节点：com → b（通配挂父域最深节点）或 com → a → www（精确挂末端）
        Node node = root;
        int end = domain.length();
        while (end > 0) {
            int dot = domain.lastIndexOf('.', end - 1);
            int start = dot + 1;
            String label = domain.substring(start, end);
            node = node.children.computeIfAbsent(label, k -> new Node());
            end = start - 1;
        }
        if (wildcard) {
            node.wildcard = rule;
        } else {
            node.exact = rule;
        }
    }

    /** DNS 主机名合法性：点分标签 1-63 位 ASCII 字母数字连字符，首尾禁连字符，总长 ≤253。 */
    private static boolean isValidHostname(String hostname) {
        if (hostname.isEmpty() || hostname.length() > 253) {
            return false;
        }
        int labelLength = 0;
        for (int i = 0; i < hostname.length(); i++) {
            char c = hostname.charAt(i);
            if (c == '.') {
                if (labelLength == 0 || labelLength > 63) {
                    return false;
                }
                labelLength = 0;
                continue;
            }
            boolean asciiAlnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9');
            if (!asciiAlnum && c != '-') {
                return false;
            }
            if (c == '-' && (labelLength == 0 || i + 1 == hostname.length()
                    || hostname.charAt(i + 1) == '.')) {
                return false;
            }
            labelLength++;
        }
        return labelLength > 0 && labelLength <= 63;
    }

    private static boolean hasUpperCase(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                return true;
            }
        }
        return false;
    }

    /**
     * 树节点：构建期填充，构建完成后只读（经 AtomicReference 安全发布）。
     * exact 为精确命中规则；wildcard 为「以本节点为父域的 *. 系」通配规则。
     */
    private static final class Node {
        private final Map<String, Node> children = new HashMap<>();
        private DomainRoutingRule exact;
        private DomainRoutingRule wildcard;
    }
}