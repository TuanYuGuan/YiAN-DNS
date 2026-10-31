import com.example.dns.filter.parse.*;
import com.example.dns.filter.rule.*;
var rules = RuleParser.parseList("10.1.2.3 internal.example.com\n2001:db8::9 v6.example.com\n0.0.0.0 blocked.example.com", "t");
rules.forEach(r -> System.out.println(r.kind()+" "+r.pattern()+" -> "+r.rewriteTarget()));
var group = FilterRuleGroup.builder("r").type(RuleGroupType.REWRITE).addRules(rules).build();
System.out.println("count="+group.ruleCount()+" warnings="+group.warnings());
System.out.println(group.findBest("internal.example.com", com.example.dns.api.RecordType.A, "*", false, false));
/exit