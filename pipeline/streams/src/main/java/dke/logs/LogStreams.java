package dke.logs;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.kafka.common.serialization.Serdes;
import org.apache.kafka.streams.*;
import org.apache.kafka.streams.kstream.*;
import org.apache.kafka.streams.processor.api.*;
import org.apache.kafka.streams.state.*;

public final class LogStreams {
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Duration WINDOW = Duration.ofMinutes(5);
    private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);
    private static final Pattern KLOG = Pattern.compile("^([IWEF])\\d{4}\\s+\\d{2}:\\d{2}:\\d{2}\\.\\d+\\s+\\d+\\s+");
    private static final String LEVELS = "(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERR(?:OR)?|FATAL|CRITICAL|SEVERE)";
    private static final Pattern PREFIX = Pattern.compile("(?i)^\\s*(?:(?:\\[?\\d{4}[-/]\\d{2}[-/]\\d{2}[ T][\\d:,\\.Z+\\-]+\\]?)\\s+)?\\[?"+LEVELS+"\\b");
    private static final Pattern LEVEL_KV = Pattern.compile("(?i)(?:^|\\s)(?:level|severity)=[\"']?"+LEVELS+"\\b");
    private static final Pattern VOLATILE = Pattern.compile("(?i)\\b(?:[a-f\\d]{8}-(?:[a-f\\d]{4}-){3}[a-f\\d]{12}|[a-f\\d]{12,}|\\d{4}-\\d\\d-\\d\\d[T ][\\d:.+Z-]+|\\d+\\.\\d+\\.\\d+\\.\\d+|\\d{4,})\\b");
    private static final Pattern LEVEL_NUM = Pattern.compile("\\d");
    private static final String SEEN = "seen-events";
    private static final String BOOT = "broker-0:9092,broker-1:9092,broker-2:9092";

    static ObjectNode object(String value) {
        try { return (ObjectNode)JSON.readTree(value); }
        catch (Exception ignored) { return JSON.createObjectNode(); }
    }
    static long millis(JsonNode raw) {
        return raw.path("sec").asLong()*1000L + raw.path("nano").asLong()/1_000_000;
    }
    static String text(JsonNode n,String k) { return n.path(k).asText(""); }
    static String id(long t,String... parts) {
        try {
            var hash=MessageDigest.getInstance("SHA-256");
            for (String p:parts) {
                hash.update(p.getBytes(StandardCharsets.UTF_8));
                hash.update((byte)0);
            }
            return DAY.format(Instant.ofEpochMilli(t))+"-"+HexFormat.of().formatHex(hash.digest());
        } catch (Exception e) { throw new IllegalStateException(e); }
    }
    static String canonical(String s) {
        return switch(s.toUpperCase(Locale.ROOT)) {
            case "WARNING","WARN" -> "WARN";
            case "ERR","ERROR","CRITICAL","FATAL","SEVERE" -> "ERROR";
            case "NOTICE","INFO","INFORMATION" -> "INFO";
            case "TRACE","DEBUG" -> "DEBUG";
            default -> "UNKNOWN";
        };
    }
    static String severity(String message,JsonNode structured,String priority) {
        for(String key:List.of("level","severity","severity_text","levelname","log.level","logLevel")) {
            String v=canonical(text(structured,key));
            if (!v.equals("UNKNOWN")) return v;
        }
        String nested=canonical(text(structured.path("log"),"level"));
        if (!nested.equals("UNKNOWN")) return nested;
        Matcher klog=KLOG.matcher(message);
        if(klog.find()) return switch(klog.group(1)){case "I"->"INFO";case "W"->"WARN";default->"ERROR";};
        for(Pattern p:List.of(PREFIX,LEVEL_KV)) {
            Matcher m=p.matcher(message);
            if(m.find()) return canonical(m.group(1));
        }
        if(LEVEL_NUM.matcher(priority).matches()) {
            int p=Integer.parseInt(priority);
            if(p<=3) return "ERROR";
            if(p==4) return "WARN";
            if(p<=6) return "INFO";
            if(p==7) return "DEBUG";
        }
        return "UNKNOWN";
    }
    static String normalize(String value) {
        ObjectNode raw=object(value);
        long t=millis(raw);
        String node=text(raw,"node"), source=text(raw,"source"), message=text(raw,"message").strip();
        if(node.isEmpty() || !(source.equals("kubelet")||source.equals("pods")) || t<=0 || message.isEmpty()) return null;
        ObjectNode inside=message.startsWith("{")?object(message):JSON.createObjectNode();
        String level=severity(message,inside,text(raw,"priority"));
        String representative=message;
        for(String k:List.of("message","msg","log.original")) {
            if(inside.path(k).isTextual()) { representative=text(inside,k); break; }
        }
        String template=VOLATILE.matcher(KLOG.matcher(representative).replaceFirst("")).replaceAll("<value>")
                            .replaceAll("\\s+"," ").strip();
        template=template.substring(0,Math.min(template.length(),800));
        long start=Math.floorDiv(t,WINDOW.toMillis())*WINDOW.toMillis();
        String uid=text(raw,"pod_uid"),container=text(raw,"container");
        String event=id(t,node,source,uid,container,text(raw,"position"),Long.toString(t),text(raw,"nano"),message);
        String group=id(start,node,source,uid,container,level,template,Long.toString(start));
        var out=JSON.createObjectNode();
        for(String k:List.of("node","source","namespace","pod","pod_uid","container","stream"))
            if(raw.hasNonNull(k)) out.put(k,text(raw,k));
        out.put("at",t).put("event_id",event).put("group_id",group).put("level",level)
           .put("pattern",template).put("message",message).put("window_start",start)
           .put("verification",text(raw,"namespace").equals("dke-logmanager") && text(raw,"pod").startsWith("logproof-"));
        return out.toString();
    }
    static final class Unique extends ContextualFixedKeyProcessor<String,String,String> {
        private WindowStore<String,Long> seen;
        @Override public void init(FixedKeyProcessorContext<String,String> ctx) {
            super.init(ctx);
            seen=ctx.getStateStore(SEEN);
        }
        @Override public void process(FixedKeyRecord<String,String> r) {
            if(seen.fetch(r.key(),r.timestamp())==null) {
                seen.put(r.key(),1L,r.timestamp());
                context().forward(r);
            }
        }
    }
    static String aggregate(String key,String value,String state) {
        ObjectNode e=object(value), g=object(state);
        long at=e.path("at").asLong();
        if(!g.has("count")) {
            for(String k:List.of("node","source","namespace","pod","pod_uid","container","level","pattern",
                                 "group_id","window_start","verification")) if(e.has(k)) g.set(k,e.get(k));
            g.put("first_seen",at).put("last_seen",at).put("count",0).putArray("sample_ids");
        }
        g.put("count",g.path("count").asLong()+1);
        g.put("first_seen",Math.min(at,g.path("first_seen").asLong()));
        g.put("last_seen",Math.max(at,g.path("last_seen").asLong()));
        ArrayNode samples=(ArrayNode)g.get("sample_ids");
        if(samples.size()<5) samples.add(text(e,"event_id"));
        return g.toString();
    }
    public static void main(String[] args) {
        var props=new Properties();
        props.put(StreamsConfig.APPLICATION_ID_CONFIG,"dke-log-streams-v1");
        props.put(StreamsConfig.BOOTSTRAP_SERVERS_CONFIG,BOOT);
        props.put(StreamsConfig.DEFAULT_KEY_SERDE_CLASS_CONFIG,Serdes.StringSerde.class);
        props.put(StreamsConfig.DEFAULT_VALUE_SERDE_CLASS_CONFIG,Serdes.StringSerde.class);
        props.put(StreamsConfig.PROCESSING_GUARANTEE_CONFIG,StreamsConfig.EXACTLY_ONCE_V2);
        props.put(StreamsConfig.REPLICATION_FACTOR_CONFIG,3);
        props.put(StreamsConfig.STATE_DIR_CONFIG,"/tmp/streams");
        props.put(StreamsConfig.COMMIT_INTERVAL_MS_CONFIG,2000);
        props.put("consumer.auto.offset.reset","earliest");
        var b=new StreamsBuilder();
        b.addStateStore(Stores.windowStoreBuilder(Stores.persistentWindowStore(SEEN,Duration.ofDays(4),Duration.ofMillis(1),false),
                                                   Serdes.String(),Serdes.Long()));
        var input=Consumed.with(Serdes.String(),Serdes.String()).withTimestampExtractor((r,last)->{
            long t=millis(object(String.valueOf(r.value())));
            return t>0 && t<=System.currentTimeMillis()+300_000 ? t : Math.max(r.timestamp(),0);
        });
        var events=b.stream("dke.logs.raw",input).mapValues(LogStreams::normalize)
                .filter((k,v)->v!=null).selectKey((k,v)->text(object(v),"event_id"))
                .repartition(Repartitioned.as("by-event-id"))
                .processValues(Unique::new,SEEN);
        events.to("dke.logs.events");
        events.filter((k,v)->List.of("WARN","ERROR").contains(text(object(v),"level"))).to("dke.logs.alerts");
        events.groupBy((k,v)->text(object(v),"group_id"),Grouped.with(Serdes.String(),Serdes.String()))
              .windowedBy(TimeWindows.ofSizeAndGrace(WINDOW,Duration.ofHours(24)))
              .aggregate(()->"{}",LogStreams::aggregate,Materialized.as("five-minute-groups"))
              .toStream().selectKey((k,v)->k.key()).to("dke.logs.groups");
        KafkaStreams app=new KafkaStreams(b.build(),props);
        app.setStateListener((next,previous)->{
            var flag=java.nio.file.Path.of("/tmp/streams-ready");
            try {
                if(next==KafkaStreams.State.RUNNING) java.nio.file.Files.writeString(flag,"running");
                else java.nio.file.Files.deleteIfExists(flag);
            } catch (java.io.IOException e) { throw new IllegalStateException(e); }
        });
        app.setUncaughtExceptionHandler(t->{
            t.printStackTrace();
            System.exit(1);
            return org.apache.kafka.streams.errors.StreamsUncaughtExceptionHandler.StreamThreadExceptionResponse.SHUTDOWN_CLIENT;
        });
        Runtime.getRuntime().addShutdownHook(new Thread(()->app.close(Duration.ofSeconds(12))));
        app.start();
    }
}
