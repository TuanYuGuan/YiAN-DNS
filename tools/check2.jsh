import com.example.dns.filter.parse.*;
import com.example.dns.filter.rule.*;
var rules = RuleParser.parseList("a.example.com 1.2.3.4\nb.example.com origin.example.net\nx.example.com y.example.net\ny.example.net x.example.com", "rewrite");
rules.forEach(r -> System.out.println(r.kind()+" "+r.pattern()+" -> "+r.rewriteTarget()));
var res = RewriteCycleDetector.sanitize(rules);
System.out.println("size="+res.rules().size()+" warnings="+res.warnings());
res.rules().forEach(r -> System.out.println("kept "+r.pattern()+" -> "+r.rewriteTarget()));
/exit
