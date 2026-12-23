"""AOTopsy 1.6.0 `export-dart` spelling, as the calibration plants
showed it (plant.py calib, calibrate.py)."""
import re
from adapters.lines import results
from ir import Dialect, strip_comments


# Where the field is that AOTopsy prints by name, of the names it prints for the planted
# programs of seeds 20261215 and 777. `NAME` is a field of a class of the fixture;
# `NAME_<address>` is the field the accessor at that address touches. The offsets are
# those of the fixture's own layouts and code, of the five that a planted program uses
# (gen.OFFS); test_the_benchmark_knows_where_a_field_aotopsy_names_is reads them again.
FIELDS = {}
for _at, _names in (
        ((7,),
         "_hue first_ce100 first_ce26c first_ce3d8 first_ce544 flags_fa810 "
         "hasScheme_160e98 hashCode_fe3a0 hashCode_fe3f8 hashCode_fe970 "
         "height_2a270 isEmpty_2517c languageCode_9fc88 red_1511e0"),
        ((7, 15),
         "_name hashCode_fe820 inlinePlaceholderBoxes_71708"),
        ((7, 15, 23),
         "first_ce880"),
        ((7, 23),
         "first_ce30c first_ce478"),
        ((7, 39),
         "colorSpace_1734f4"),
        ((15,),
         "_tone countryCode_9fc38 hasAuthority_162110 iconColor_16e014 "
         "isNotEmpty_ff380 renderObjectAttachingChild_155928 single_2f428"),
        ((23,),
         "_current _hadPrimaryFocus _listenable _samplerCount canvas_5d758 "
         "fadeTransition g hasAbsolutePath_160eb8 rootNode_11332c "
         "textDirection_92f0c transform_199254"),
        ((31,),
         "_animation _center _descendantsWereFocusable "
         "_localizationsResolver buildScope_160698 device ellipsis_3524c "
         "hasFragment_161824 memberName_d202c validationResult_3a57c"),
        ((39,),
         "_actionMap _alpha canRequestFocus_9c488 colorSpace pathSegments "
         "userGestureInProgress_86ed0")):
    FIELDS.update(dict.fromkeys(_names.split(), _at))
# A name given by use, as it gives `t1`: it is printed for `f7`.
FIELDS.update(dict.fromkeys(("accumulator", "counter", "flag", "result"), (7,)))


class Aotopsy(Dialect):
    name = "aotopsy"
    callee = {"Matrix4.clone_588"}
    ALIAS = {"arg0": "x1", "arg1": "x2", "arg2": "x3", "argsDesc": "x4", "arg3": "x5", "arg4": "x6",
             "arg5": "x7", "null": "x22", "CODE": "x24", "PP": "x27", "HEAP_BITS": "x28",
             "THR": "x26", "SP": "x15", "FP": "x29", "LR": "x30"}

    def body_lines(self, text):
        lines = text.rstrip().split("\n")[1:-1]          # `dynamic NAME_<pc>() {` and the closing brace
        out = []
        for ln in lines:
            st = ln.strip()
            # Code AOTopsy says it left out of its structured walk is unknown.
            # Reaching the marker or an orphan block stops the run there.
            if st.startswith("// --- code omitted by the structured walk") or st.startswith("// orphan block"):
                out.append("__abort;")
                continue
            # `_block_N()` calls a block AOTopsy outlined after the function's closing brace; its
            # body jumps to labels of this function, so a literal run cannot follow it: unknown.
            if re.search(r"\b_block_\d+\(\)", re.sub(r"//.*", "", ln)):
                out.append("__abort;")
                continue
            out.append(strip_comments(ln))
        return results(out)

    def attr(self, f):
        m = re.fullmatch(r"f(\d+)", f)
        if m:
            return int(m.group(1)), None
        if f == "type_arguments_field":
            return 7, None
        return None                             # a name no offset is known for (FIELDS)


DIALECT = Aotopsy()
