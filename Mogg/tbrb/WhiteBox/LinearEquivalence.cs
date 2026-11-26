using TbrbCrypto.Primitives;
using System;
using System.Collections.Generic;

namespace TbrbCrypto.WhiteBox;

/// <summary>
/// Finds GF(2)-linear byte maps A and B with <c>B(encoded(x)) == reference(A(x))</c> for every x.
/// </summary>
/// <remarks>
/// Depth-first search: guess A on one new basis input, propagate the equation in both directions
/// until nothing changes, and backtrack as soon as either map stops being linear and injective.
/// </remarks>
internal static class LinearEquivalence
{
    /// <summary>Lazily yields every output map B (as a 256-entry table) that solves the equation.</summary>
    public static IEnumerable<byte[]> FindOutputMaps(byte[] reference, byte[] encoded)
    {
        var problem = new Problem(reference, encoded);
        return Search(problem, new LinearMap(), new LinearMap());
    }

    sealed record Problem(byte[] Reference, byte[] Encoded)
    {
        public byte[] InverseReference { get; } = Permutation.Invert(Reference);
        public byte[] InverseEncoded { get; } = Permutation.Invert(Encoded);
    }

    static IEnumerable<byte[]> Search(Problem problem, LinearMap inputMap, LinearMap outputMap)
    {
        if (!Propagate(problem, inputMap, outputMap)) yield break;

        if (inputMap.Rank == 8 && outputMap.Rank == 8)
        {
            for (int x = 0; x < 256; x++)
                if (outputMap.Values[problem.Encoded[x]] != problem.Reference[inputMap.Values[x]]) yield break;
            yield return outputMap.Values;
            yield break;
        }

        int input = Array.IndexOf(inputMap.Known, false);
        for (int value = 0; value < 256; value++)
        {
            if (inputMap.Used[value]) continue;
            LinearMap nextInput = inputMap.Clone();
            if (!nextInput.Add(input, value)) continue;
            foreach (byte[] result in Search(problem, nextInput, outputMap.Clone()))
                yield return result;
        }
    }

    // Enforces outputMap(encoded(x)) == reference(inputMap(x)) in both directions until stable.
    static bool Propagate(Problem problem, LinearMap inputMap, LinearMap outputMap)
    {
        bool changed = true;
        while (changed)
        {
            changed = false;
            for (int x = 0; x < 256; x++)
            {
                if (!inputMap.Known[x]) continue;
                int y = problem.Encoded[x];
                int value = problem.Reference[inputMap.Values[x]];
                if (outputMap.Known[y] && outputMap.Values[y] == value) continue;
                int rank = outputMap.Rank;
                if (!outputMap.Add(y, value)) return false;
                changed |= outputMap.Rank != rank;
            }
            for (int y = 0; y < 256; y++)
            {
                if (!outputMap.Known[y]) continue;
                int x = problem.InverseEncoded[y];
                int value = problem.InverseReference[outputMap.Values[y]];
                if (inputMap.Known[x] && inputMap.Values[x] == value) continue;
                int rank = inputMap.Rank;
                if (!inputMap.Add(x, value)) return false;
                changed |= inputMap.Rank != rank;
            }
        }
        return true;
    }

    /// <summary>A partially known linear byte map, closed under XOR of its known inputs.</summary>
    sealed class LinearMap
    {
        public readonly byte[] Values = new byte[256];
        public readonly bool[] Known = new bool[256];
        public readonly bool[] Used = new bool[256];
        public int Rank;

        public LinearMap() => Known[0] = Used[0] = true;

        public LinearMap Clone()
        {
            var copy = new LinearMap { Rank = Rank };
            Values.CopyTo(copy.Values, 0);
            Known.CopyTo(copy.Known, 0);
            Used.CopyTo(copy.Used, 0);
            return copy;
        }

        /// <summary>Adds input -> value and every XOR combination with known pairs; false on contradiction.</summary>
        public bool Add(int input, int value)
        {
            if (Known[input]) return Values[input] == value;
            if (Used[value]) return false;
            var knownInputs = new int[1 << Rank];
            int count = 0;
            for (int i = 0; i < 256; i++) if (Known[i]) knownInputs[count++] = i;
            for (int i = 0; i < count; i++)
            {
                int newInput = knownInputs[i] ^ input;
                int newValue = Values[knownInputs[i]] ^ value;
                Values[newInput] = (byte)newValue;
                Known[newInput] = Used[newValue] = true;
            }
            Rank++;
            return true;
        }
    }
}
