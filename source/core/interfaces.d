module core.interfaces;

import core.finding : Finding;

struct ScanTarget
{
    string filePath;
    string content;
}

interface Detector
{
    string name() const @safe;
    Finding[] detect(const ref ScanTarget target) @safe;
}
